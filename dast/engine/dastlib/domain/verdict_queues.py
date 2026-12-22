"""Queue-candidate projections shared by workflow and run services."""

from dataclasses import dataclass

from dastlib.domain.check_result_models import VerdictStatus, is_derived_check_id


@dataclass(frozen=True)
class VerdictCandidate:
    item: str
    target: str
    verdict_id: str


def prodval_candidates(rows, *, production=None):
    """Return distinct vulnerable verdict items that require production validation.

    A verdict on a production address already is the production verdict, and one whose component
    production does not carry has nothing there to validate (`ProductionSurface.owes_validation`).
    """
    candidates = []
    seen = set()
    for row in rows.rows:
        check_id = str(row.check_id or "")
        owes = bool(
            check_id.strip()
            and row.status == VerdictStatus.VULN
            and not is_derived_check_id(check_id)
            and not (production and not production.owes_validation(row.target))
        )
        candidate = VerdictCandidate(row.item, row.target, row.identity)
        if owes and row.item and candidate not in seen:
            seen.add(candidate)
            candidates.append(candidate)
    return tuple(candidates)
