"""The captured response a logged activity step cites, as a report shows it."""

from __future__ import annotations

from dastlib import kernel as kernel_mod, run_folder


def cited_response(runs_dir, run_id, evidence_file, *, limit):
    """The text of the evidence file a step cites, truncated to `limit`, or `""` when it cites none.

    A cited file this cannot read answers with a marked sentence rather than with nothing: the step
    names it as its evidence, and an empty response reads as a command that returned nothing — the
    opposite conclusion. Both report pages ask this, with their own limits and one answer.

    `ValueError` is caught beside `OSError` because a recorded name carrying an embedded NUL raises it
    from `open` itself, and one such row would otherwise cost the whole report.
    """
    if not evidence_file:
        return ""
    try:
        with open(run_folder.run_file(runs_dir, run_id, evidence_file), errors="replace") as handle:
            return handle.read()[:limit]
    except (OSError, ValueError) as error:
        return kernel_mod.engine_note(
            f"evidence {evidence_file} could not be read: {getattr(error, 'strerror', '') or error}")
