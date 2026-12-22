"""The independent side of a run's log check: what its transcripts show, and what prevented the check.

Beside `transcript_reader`, which says what a Bash call is, because this decides which calls a run is
answerable for. Separate from the audit's command module, whose other half — the canary and the engine
self-test — answers to hook timing and durable-push readiness rather than to this.
"""

from __future__ import annotations

import dataclasses
import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.findings import transcript_reader as transcript_reader_mod
from dastlib.run import session_registry as session_registry_mod


def _transcript_epoch(timestamp_text):
    if not timestamp_text:
        return None
    try:
        import datetime as datetime_mod

        timestamp_value = datetime_mod.datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        return (timestamp_value if timestamp_value.tzinfo else timestamp_value.astimezone()).timestamp()
    except Exception:
        return None


def _run_window_start(runs_dir, run_id):
    return _transcript_epoch(run_folder.meta(runs_dir, run_id).get("created_at"))


def _run_window_end(runs_dir, run_id):
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(activity_log_path):
        return None
    activity_timestamps = []
    for row, _line in kernel_mod.jsonl_rows(activity_log_path):
        if row is not None:
            activity_timestamps.append(_transcript_epoch(row.get("ts")))
    activity_timestamps = [timestamp for timestamp in activity_timestamps if timestamp]
    return (max(activity_timestamps) + 120) if activity_timestamps else None


def _within_run_window(timestamp_epoch, run_start_epoch, run_end_epoch):
    """Whether one call belongs to this run. A call the transcript does not stamp cannot be placed,
    and counts: an unplaceable call is still a call the hook's log has to account for."""
    if timestamp_epoch is None:
        return True
    if run_start_epoch is not None and timestamp_epoch < run_start_epoch:
        return False
    return run_end_epoch is None or timestamp_epoch <= run_end_epoch


@dataclasses.dataclass(frozen=True, slots=True)
class TranscriptReconciliation:
    """The independent side of the reconciliation against the hook's own log, and why it is unknown.

    `calls` is what the readable transcripts showed, and `None` whenever no count was reached — a run
    that registered no transcript, and a registry that could not be read.
    `unreadable` names every transcript that could not be read, so `countable` —
    not `calls` — is what says the count may be compared with the hook's log. The two unavailable
    answers are not the same: one is a reconciliation with nothing to compare, the other is a
    reconciliation that was prevented, and reporting both alike tells an operator the log is fine
    when nothing checked it.
    """

    calls: int | None = None
    unreadable: tuple[str, ...] = ()

    #: Child-agent transcript paths that named no file when their writer reported them — a spawn that
    #: stopped before its first turn. Separate from `unreadable` because there are no calls behind such
    #: a path to reconcile. Reported, so that answer is visible rather than the one event this
    #: reconciliation cannot see.
    unwritten: tuple[str, ...] = ()

    #: A deep run registers a transcript per subagent, and a host that has cleaned them loses them
    #: all at once. Naming every one buries the sentence that says what it means, so the line names a
    #: few and says where the rest are.
    NAMED_IN_SUMMARY = 3

    def unreadable_summary(self) -> str:
        """The first `NAMED_IN_SUMMARY` unreadable transcripts as one clause, with the rest counted
        and the complete set located.

        Located rather than listed: the run's session registry holds every transcript it registered,
        and the unreadable ones are the registered paths that no longer resolve — so the full set is
        recomputable from a durable file and does not have to be carried in a line an operator reads.
        """
        named = kernel_mod.named_with_remainder(self.unreadable, self.NAMED_IN_SUMMARY, separator="; ")
        if len(self.unreadable) <= self.NAMED_IN_SUMMARY:
            return named
        return f"{named} — full list: the run's session registry, minus what is on disk"

    def unwritten_summary(self) -> str:
        """The unwritten paths as one clause: the first `NAMED_IN_SUMMARY` by name and the rest counted."""
        return kernel_mod.named_with_remainder(self.unwritten, self.NAMED_IN_SUMMARY, separator="; ")

    def counted_clause(self) -> str:
        """What the readable transcripts did show, said so it cannot be read as a comparison.

        Empty when no count was reached at all, which is a different answer from a count of zero.
        """
        if self.calls is None:
            return ""
        return f" ({self.calls} call(s) counted across the transcripts that could be read, not compared)"

    @property
    def countable(self) -> bool:
        """Whether the count may be compared with the hook's log.

        A run with an unreadable transcript is not countable even though `calls` holds what the other
        transcripts showed: a partial count compared against a complete log reads as a log with more
        entries than calls, which is the direction that reports a healthy run — and this is the only
        check that would otherwise notice a lost firing.
        """
        return self.calls is not None and not self.unreadable


def transcript_reconciliation(runs_dir, run_id):
    """What this run's registered transcripts show about its Bash calls: the count of the distinct
    ones inside the run window, and every transcript that could not be read.

    `transcript_reader` says what a call is; this decides which calls this run is answerable for.
    """
    try:
        rows = session_registry_mod.strict_records(runs_dir, run_id)
    except OSError as failure:
        # The registry says which transcripts this run is answerable for. Unreadable, it cannot say,
        # and no transcript can be compared — which is a prevented reconciliation, not a run that
        # registered nothing. Reported with no count, because none was reached.
        return TranscriptReconciliation(unreadable=(f"session registry is unreadable: {failure}",))
    registered, seen = [], set()
    unwritten, unwritten_seen = [], set()
    for row in rows:
        path = str(row.transcript or "")
        if path and path not in seen:
            registered.append(path)
            seen.add(path)
        reported = str(row.transcript_unwritten or "")
        if reported and reported not in unwritten_seen:
            unwritten.append(os.path.basename(reported))
            unwritten_seen.add(reported)
    if not registered:
        return TranscriptReconciliation(unwritten=tuple(unwritten))

    # `transcript_records` answers only with the files that are still there, so a registered
    # transcript that has been removed, rotated or archived off this host is absent from it. Taken
    # alone that is indistinguishable from a run that registered no session, which is the one answer
    # this reconciliation must never give for a transcript it was told to check.
    present = {str(row.transcript or "") for row in session_registry_mod.transcript_records(runs_dir, run_id)}
    run_start_epoch = _run_window_start(runs_dir, run_id)
    run_end_epoch = _run_window_end(runs_dir, run_id)
    bash_call_count = 0
    unreadable = []
    for path in registered:
        if path not in present:
            unreadable.append(f"{os.path.basename(path)}: registered transcript is missing")
            continue
        try:
            calls = transcript_reader_mod.shell_calls(path)
        except OSError as failure:
            # Named and carried on, not returned: one damaged file degrades the reconciliation rather
            # than cancelling it, so what the other transcripts show is still reported.
            unreadable.append(f"{os.path.basename(path)}: {failure}")
            continue
        bash_call_count += sum(
            1
            for call in calls
            if _within_run_window(_transcript_epoch(call.ts), run_start_epoch, run_end_epoch)
        )
    return TranscriptReconciliation(
        calls=bash_call_count, unreadable=tuple(unreadable), unwritten=tuple(unwritten)
    )
