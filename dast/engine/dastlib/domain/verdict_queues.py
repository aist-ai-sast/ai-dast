"""Queue-candidate projections shared by workflow and run services."""

from dataclasses import dataclass

from dastlib.domain.check_result_models import VerdictStatus, is_derived_check_id


@dataclass(frozen=True)
class VerdictCandidate:
    item: str
    target: str
    verdict_id: str


def prodval_candidates(rows, *, production_asset=""):
    """Return distinct vulnerable verdict items that require production validation."""
    candidates = []
    seen = set()
    for row in rows.rows:
        check_id = str(row.check_id or "")
        owes = bool(
            check_id.strip()
            and row.status == VerdictStatus.VULN
            and not is_derived_check_id(check_id)
            and (not production_asset or row.target != production_asset)
        )
        candidate = VerdictCandidate(row.item, row.target, row.identity)
        if owes and row.item and candidate not in seen:
            seen.add(candidate)
            candidates.append(candidate)
    return tuple(candidates)
