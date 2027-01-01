"""Coverage persistence and typed selection values for the network scenario."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dastlib.domain.plan_models import PlanSection
from dastlib.scenarios.network import assets as assets_mod, models as models_mod


@dataclass(frozen=True, slots=True)
class PoolDelta:
    appeared: tuple[str, ...]
    changed: tuple[str, ...]
    vanished: tuple[str, ...]


class SelectionCandidate(models_mod.PerimeterEndpoint):
    """One endpoint enriched with current role and exposure-change state."""

    fingerprint_changed_at: str = ""


@dataclass(frozen=True, slots=True)
class ReconciledPool:
    endpoints: tuple[SelectionCandidate, ...]
    coverage: dict[str, assets_mod.AssetCoverage]
    delta: PoolDelta


@dataclass(frozen=True, slots=True)
class RankedScope:
    ranked: tuple[dict[str, Any], ...]
    selected: tuple[dict[str, Any], ...]
    deferred: tuple[dict[str, Any], ...]
    covered_elsewhere: tuple[dict[str, str], ...]
    excluded: tuple[dict[str, str], ...]


class PerimeterAssetRepository:
    """Own SQL access to the current perimeter asset pool."""

    def __init__(self, connection, target: str):
        self.connection = connection
        self.target = target

    def coverage(self, skills) -> dict[str, assets_mod.AssetCoverage]:
        rows = self.connection.execute(
            "SELECT cr.asset, cr.check_id, MAX(r.run_date), MAX(COALESCE(p.section, '')=?) "
            "FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
            "LEFT JOIN plan_rows p ON p.run_id=cr.run_id AND p.row_id=cr.check_id "
            "WHERE r.target=? AND cr.asset != '' AND COALESCE(p.section, '') != ? GROUP BY cr.asset, cr.check_id",
            (PlanSection.FLOOR, self.target, PlanSection.RETEST),
        ).fetchall()
        return assets_mod.coverage_by_asset(rows, max(len(skills), 1))

    def reconcile(self, endpoints, run_date: str) -> tuple[list[SelectionCandidate], PoolDelta]:
        known = {
            asset: {"fingerprint": fingerprint, "changed_at": changed_at, "last_seen": last_seen}
            for asset, fingerprint, changed_at, last_seen in self.connection.execute(
                "SELECT asset, fingerprint, fingerprint_changed_at, last_seen FROM perimeter_assets WHERE target=?",
                (self.target,),
            ).fetchall()
        }
        appeared = []
        changed = []
        candidates = []
        for raw_endpoint in endpoints:
            endpoint = (
                raw_endpoint
                if isinstance(raw_endpoint, models_mod.PerimeterEndpoint)
                else models_mod.PerimeterEndpoint.model_validate(raw_endpoint)
            )
            endpoint = endpoint.model_copy(update={"role": assets_mod.service_role(endpoint.name)})
            payload = endpoint.model_dump(by_alias=True, exclude_unset=True)
            name = endpoint.name
            fingerprint = assets_mod.exposure_fingerprint(payload)
            prior = known.get(name)
            changed_at = (prior or {}).get("changed_at") or ""
            if prior is None:
                appeared.append(name)
            elif prior.get("fingerprint") != fingerprint:
                changed_at = run_date
                changed.append(name)
            exposure = ",".join(str(port) for port in endpoint.ports)
            self.connection.execute(
                "INSERT INTO perimeter_assets(target, asset, first_seen, last_seen, fingerprint, "
                "fingerprint_changed_at, exposure) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(target, asset) DO UPDATE SET last_seen=excluded.last_seen, "
                "fingerprint=excluded.fingerprint, fingerprint_changed_at=excluded.fingerprint_changed_at, "
                "exposure=excluded.exposure",
                (self.target, name, run_date, run_date, fingerprint, changed_at, exposure),
            )
            candidates.append(
                SelectionCandidate.model_validate(
                    {
                        **endpoint.model_dump(by_alias=True, exclude_unset=True),
                        "fingerprint_changed_at": changed_at,
                    }
                )
            )
        current_names = {candidate.name for candidate in candidates}
        return candidates, PoolDelta(
            appeared=tuple(appeared),
            changed=tuple(changed),
            vanished=tuple(sorted(name for name in known if name not in current_names)),
        )

    def commit_and_close(self) -> None:
        self.connection.commit()
        self.connection.close()


def reconcile_pool(repository, endpoints, skills, run_date) -> ReconciledPool:
    """Read coverage, reconcile the pool, then commit and close its repository."""
    coverage = repository.coverage(skills)
    candidates, delta = repository.reconcile(endpoints, run_date)
    repository.commit_and_close()
    return ReconciledPool(tuple(candidates), coverage, delta)


def rank_scope(
    pool,
    claimed,
    excluded,
    *,
    run_date,
    limit,
    recheck_after_days,
    deep_recheck_after_days,
    per_role_cap,
):
    """Leave out hosts another target owns and hosts this target excludes, rank the rest, and select the
    bounded scope.

    Both are left out before ranking: a host that is never tested is never covered, so ranked it would head
    every slice and take a slot the run then cannot spend.
    """
    covered_elsewhere = tuple(
        {"name": endpoint.name, "covered_by": claimed[endpoint.name]}
        for endpoint in pool.endpoints
        if endpoint.name in claimed
    )
    kept_out = tuple(
        {"name": endpoint.name, "excluded_by": excluded[endpoint.name]}
        for endpoint in pool.endpoints
        if endpoint.name in excluded and endpoint.name not in claimed
    )
    candidates = [
        endpoint.model_dump(by_alias=True, exclude_unset=True)
        for endpoint in pool.endpoints
        if endpoint.name not in claimed and endpoint.name not in excluded
    ]
    ranked = assets_mod.rank_by_coverage(
        candidates,
        pool.coverage,
        run_date,
        recheck_after_days=recheck_after_days,
        deep_recheck_after_days=deep_recheck_after_days,
    )
    selected, deferred = assets_mod.select_scope(ranked, limit, per_role_cap=per_role_cap)
    return RankedScope(tuple(ranked), tuple(selected), tuple(deferred), covered_elsewhere, kept_out)
