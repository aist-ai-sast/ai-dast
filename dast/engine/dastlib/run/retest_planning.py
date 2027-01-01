"""The plan of a re-test run: one row per finding it was launched with."""

from __future__ import annotations

import functools
import hashlib
from dataclasses import dataclass
from typing import ClassVar

from dastlib.domain import (
    check_result_models as check_result_models_mod,
    host_scope as host_scope_mod,
    plan_models as plan_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.plan_models import PlanRow, PlanRowOrigin, PlanRowStatus
from dastlib.domain.retest_models import RetestSubject
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry.target_spec import ExcludedHostNamed, TargetSpec
from dastlib.run import artifact_facts as artifact_facts_mod
from dastlib.store.history_store import HistoryDatabase
from dastlib.workflow import result_identity as result_identity_mod


@dataclass(frozen=True)
class RecordedFindings:
    """The findings one target's earlier runs recorded, found by the id each was exported under."""

    history_db: HistoryDatabase
    target_name: str
    #: The run asking, whose own verdicts are its answers rather than findings to ask about.
    run_id: str

    #: The plan-row fields that name a recorded finding, in the order the query returns them.
    _SOURCE: ClassVar[tuple[str, ...]] = (
        "source_run", "source_date", "check_id", "item", "target", "source_verdict_id")

    def find(self, subject: RetestSubject) -> PlanRow | None:
        """The newest record of the finding a subject names.

        A re-test's own record answers only when no other run holds the finding: it carries no report, and what
        it rested on is the earlier attempt rather than the finding.
        """
        return next(iter(self._by_id.get(subject.finding_id, ())), None)

    @functools.cached_property
    def _by_id(self) -> dict[str, list[PlanRow]]:
        by_id = {}
        for *source, finding_key in self._recorded():
            row = PlanRow(**dict(zip(self._SOURCE, source, strict=True)))
            by_id.setdefault(finding_key, []).append(row)
        return by_id

    def _recorded(self):
        if not self.history_db.exists():
            return []
        connection = self.history_db.connect()
        try:
            return connection.execute(
                "SELECT cr.run_id, r.run_date, cr.check_id, cr.item, cr.target, cr.verdict_id, cr.finding_key "
                "FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
                "WHERE r.target=? AND cr.run_id!=? AND cr.status IN (?,?) "
                f"AND {check_result_models_mod.not_derived_verdict_sql('cr')} "
                "ORDER BY COALESCE(r.run_type,'')=?, r.run_date DESC, cr.run_id DESC, cr.verdict_id",
                (self.target_name, self.run_id, VerdictStatus.VULN.value, VerdictStatus.INCONCLUSIVE.value,
                 plan_models_mod.RunType.RETEST.value),
            ).fetchall()
        finally:
            connection.close()


def row_id(subject):
    """The plan row that re-tests a finding, the same whenever the plan is built."""
    return f"{plan_models_mod.PlanSection.RETEST}-{hashlib.sha256(subject.finding_id.encode()).hexdigest()[:12]}"


@dataclass(frozen=True)
class RetestPlanner:
    """Turns what a re-test was asked into plan rows, naming why a subject cannot be re-tested as asked."""

    spec: TargetSpec
    findings: RecordedFindings
    runs_dir: str

    @classmethod
    def of(cls, spec, *, target_name, runs_dir, history_db, run_id=""):
        return cls(spec, RecordedFindings(history_db, target_name, run_id), runs_dir)

    def rows(self, subjects) -> list[PlanRow]:
        """One row per subject, in the order asked; one that cannot be re-tested is `cannot-perform`."""
        return [self._row(subject) for subject in subjects]

    def _row(self, subject):
        source = self.findings.find(subject) or PlanRow()
        source = source.model_copy(update=self._original_work(source))
        refusal = self._refusal(subject, source)
        return source.model_copy(update={
            "id": row_id(subject),
            "origin": PlanRowOrigin.RETEST,
            "status": PlanRowStatus.CANNOT_PERFORM if refusal else PlanRowStatus.PENDING,
            "rationale": refusal,
        })

    def _original_work(self, source):
        """The asset the finding is about, and the check and checkout it came from, so its re-test has the same."""
        if not source.source_run:
            return {}
        recorded = check_publication_mod.recorded_results(self.runs_dir, source.source_run).select(
            verdict_id=source.source_verdict_id)
        work = result_identity_mod.registered_check_source(self.runs_dir, source.source_run, source.check_id)
        return {
            "asset": recorded.asset if recorded else "",
            **({"skill": work.skill, "repository": work.repository} if work else {}),
        }

    def _refusal(self, subject, source):
        if not source.source_run:
            return f"no recorded finding {subject.finding_id!r} on this host"
        if not subject.addresses and not source.asset and self._is_on_a_host(source):
            return "the finding names no asset of the target, so where it is served now is unknown: name the address"
        # A part or a dependency is re-tested where it is served now; a host the target does not declare, where it was.
        named = subject.addresses or ([source.target] if host_scope_mod.canonical_host(source.asset) else [])
        return next((refusal for address in named if (refusal := self._address_refusal(address))), "")

    def _is_on_a_host(self, source):
        """Whether the finding was made on some host, and not on an artifact or the target as a whole."""
        return bool(host_scope_mod.canonical_host(source.target)
                    or artifact_facts_mod.launch(self.runs_dir, source.source_run).engagement_assets)

    def _address_refusal(self, address):
        if not host_scope_mod.canonical_host(address):
            return f"{address!r} is not one address a client can reach"
        declared = dict(enumerate(address for _asset, address in self.spec.declared_addresses()))
        try:
            self.spec.refuse_excluded_names((address,), declared)
        except ExcludedHostNamed as refused:
            return str(refused)
        return ""
