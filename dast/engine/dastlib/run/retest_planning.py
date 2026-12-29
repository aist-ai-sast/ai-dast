"""The plan of a re-test run: one row per finding it was launched with, each on one address."""

from __future__ import annotations

import functools
import hashlib
from collections.abc import Callable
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
from dastlib.registry.target_spec import ExcludedHostNamed, TargetSpec
from dastlib.store.history_store import HistoryDatabase
from dastlib.workflow import result_identity as result_identity_mod


@dataclass(frozen=True)
class RecordedFindings:
    """The findings one target's earlier runs recorded, found by the id each was exported under."""

    history_db: HistoryDatabase
    target_name: str
    #: The run asking, whose own verdicts are its answers rather than findings to ask about.
    run_id: str
    #: The export's rule for the id of a finding published before findings carried a key of their own.
    exported_id: Callable[[str, str, str], str]

    #: The plan-row fields that name a recorded finding, in the order the query returns them.
    _SOURCE: ClassVar[tuple[str, ...]] = (
        "source_run", "source_date", "check_id", "item", "target", "source_verdict_id")

    def find(self, subject: RetestSubject) -> PlanRow | None:
        """The newest record of the finding a subject names, from the run it names when it names one.

        A re-test's own record answers only when no other run holds the finding: it carries no report, and what
        it rested on is the earlier attempt rather than the finding.
        """
        return next(
            (row for row in self._by_id.get(subject.finding_id, ()) if subject.source_run in ("", row.source_run)),
            None,
        )

    @functools.cached_property
    def _by_id(self) -> dict[str, list[PlanRow]]:
        by_id = {}
        for *source, finding_key in self._recorded():
            row = PlanRow(**dict(zip(self._SOURCE, source, strict=True)))
            for identifier in self._ids(row, finding_key):
                by_id.setdefault(identifier, []).append(row)
        return by_id

    def _ids(self, row, finding_key):
        ids = {finding_key or ""}
        if row.check_id and row.item.strip() and row.target.strip():
            ids.add(self.exported_id(row.check_id, row.item, row.target))
        return ids - {""}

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


def planned_row(subject, rows) -> PlanRow | None:
    """The plan row made from a request, or `None` in a run that ended before it planned one."""
    return next((row for row in rows if row.id == row_id(subject, row.target)), None)


def row_id(subject, address):
    """The same finding at the same address keeps its row when the plan is built again."""
    key = "\0".join((subject.finding_id, address))
    return f"{plan_models_mod.PlanSection.RETEST}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"


@dataclass(frozen=True)
class RetestPlanner:
    """Turns what a re-test was asked into plan rows, naming why a subject cannot be re-tested as asked."""

    spec: TargetSpec
    findings: RecordedFindings
    runs_dir: str

    @classmethod
    def of(cls, spec, *, target_name, runs_dir, history_db, run_id=""):
        # Imported here: the exporter reads finished runs through this layer.
        from dastlib import aist_export

        findings = RecordedFindings(history_db, target_name, run_id, aist_export.unique_id_from_tool)
        return cls(spec, findings, runs_dir)

    def rows(self, subjects) -> list[PlanRow]:
        """One row per subject, in the order asked; one that cannot be re-tested is `cannot-perform`."""
        return [self._row(subject) for subject in subjects]

    def _row(self, subject):
        source = self.findings.find(subject)
        address = subject.address or (source.target if source is not None else "")
        refusal = self._refusal(subject, source, address)
        described = PlanRow(item=subject.title)
        return (source or described).model_copy(update={
            "id": row_id(subject, address),
            "target": address,
            "origin": PlanRowOrigin.RETEST,
            "status": PlanRowStatus.CANNOT_PERFORM if refusal else PlanRowStatus.PENDING,
            "rationale": refusal,
            **self._original_work(source),
        })

    def _original_work(self, source):
        """The check and the checkout the finding came from, so its re-test can read the same ones."""
        work = source and result_identity_mod.registered_check_source(self.runs_dir, source.source_run, source.check_id)
        return {"skill": work.skill, "repository": work.repository} if work else {}

    def _refusal(self, subject, source, address):
        if source is None and not subject.title:
            return f"no recorded finding {subject.finding_id!r} on this host; send the finding itself to re-test it"
        if len(host_scope_mod.named_hosts(address)) > 1:
            return f"{address!r} names more than one address; ask about each separately"
        if not host_scope_mod.canonical_host(address):
            return "the finding is recorded against no address; name the one to re-test it at"
        declared = dict(enumerate(address for _asset, address in self.spec.declared_addresses()))
        try:
            self.spec.refuse_excluded_names((address,), declared)
        except ExcludedHostNamed as refused:
            return str(refused)
        return ""
