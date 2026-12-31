"""Domain models for check results."""

from __future__ import annotations

import collections
import dataclasses
import json
import uuid
from enum import StrEnum
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, model_validator

from dastlib.domain.analysis_models import (
    PROD_NOT_VALIDATED,
    PROD_SAFE,
    PROD_VULNERABLE,
    DecisionTrace,
    ProdStatus,
)
from dastlib.domain.answer_facts import answer_facts
from dastlib.domain.authorship import AgentContractName, stated_by
from dastlib.domain.domain_base import ArtifactModel, Bullets, Rows, Text, comma_values
from dastlib.domain.finding_models import GRADES, FindingSeverity

#: What an unsettled answer names; `verdict` is how the contract spells such an answer.
BLOCKING_PRECONDITION = (
    "What was missing to settle {verdict}: one short sentence per missing thing, naming it first and then what showed "
    "it was missing, as in \"VPN access from the scan host: the site answers 403 on every page.\" Empty on any other."
)


class VerdictStatus(StrEnum):
    """What one recorded result claims about its asset.

    `NOT_TESTED` makes no claim, so nothing may read it as an answer: the audit holds it to no
    evidence requirement, and coverage does not count it as analysed.
    """

    SAFE = "safe"
    VULN = "vuln"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTED = "not-tested"


#: The statuses that ARE a verdict — a row carrying one makes a claim about the asset.
VERDICT_STATUSES = (VerdictStatus.SAFE, VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE)

#: The statuses that legitimately are not.
NON_VERDICT_STATUSES = (VerdictStatus.NOT_TESTED,)


#: One verdict status projected into what a finding may say about production. Declared beside the statuses
#: it reads so the engine answers this question once.
PROD_STATUS_BY_VERDICT = {
    VerdictStatus.VULN: PROD_VULNERABLE,
    VerdictStatus.SAFE: PROD_SAFE,
    VerdictStatus.INCONCLUSIVE: PROD_NOT_VALIDATED,
    VerdictStatus.NOT_TESTED: PROD_NOT_VALIDATED,
}


def prod_status_by_verdict(status) -> str:
    """Project one source or PRODVAL verdict into the finding's production vocabulary."""
    return PROD_STATUS_BY_VERDICT.get(str(status or "").strip().lower(), "")


def production_answer_address(source_check_id, item, production_address):
    """The `(check_id, item, target)` a production cross-validation of one check is recorded at.

    Stated once, so the row a prodval job owes is the row `production_answer` reads.
    """
    return (production_validation_id(source_check_id), str(item or ""), str(production_address or ""))


def production_status_rows(rows, source, production):
    """The rows that answer for production about one finding: its cross-validations, or the source itself
    when it has none and was found on production.

    A cross-validation is recorded at the production counterpart of the finding's own asset.
    """
    if not production:
        return ()
    counterpart = production.counterpart(source.target)
    if counterpart:
        address = production_answer_address(source.check_id, source.item, counterpart)
        validations = tuple(row for row in rows if (row.check_id, row.item, row.target) == address)
        if validations:
            return validations
    return (source,) if production.holds(source.target) else ()


NOT_RE_TESTED = "the finding was not re-tested on production"
UNSETTLED_ON_PRODUCTION = "the finding was examined on production itself, and its own verdict did not settle it"
UNREADABLE_RE_TEST = "the production re-test is recorded without a verdict that stands"
CONTRADICTORY_RE_TESTS = "several production re-tests are recorded for the finding, so none of them answers"


@dataclasses.dataclass(frozen=True)
class ProductionAnswer:
    """What a run says about production for one finding: the status, and what it rests on.

    A blank status is a finding whose production standing is not settled. `reason` then says why, and is blank
    itself only when the run declares no production tier.
    """

    status: ProdStatus = ""
    #: Why production is not settled, where no re-test in `validations` says it.
    reason: str = ""
    #: The cross-validation rows recorded for the finding, or none when it was found on production itself.
    validations: tuple = ()

    @property
    def contradictory(self) -> bool:
        """Whether several rows answer at the finding's one address, which settles nothing."""
        return len(self.validations) > 1


#: How a report covering several findings answers for production: by the finding that says most against it.
_REPORTED_PRODUCTION_ORDER = (PROD_VULNERABLE, "", PROD_NOT_VALIDATED, PROD_SAFE)


def _reported_together(results, verdict) -> tuple:
    """The verdicts one report on `verdict` states: its own, and each confirmed one written up in its stead."""
    return (verdict, *(source for source in results.written_up_in(verdict) if source.is_confirmed_finding))


def reported_severity(results, verdict, production) -> FindingSeverity:
    """The severity the report on `verdict` is published with: the worst among the findings it states.

    A production re-test that shows a finding there and grades it speaks for that finding.
    """
    severities = []
    for row in _reported_together(results, verdict):
        answer = production_answer(results.rows, row, production)
        re_tested = answer.validations if answer.status == PROD_VULNERABLE else ()
        graded = next((source.severity for source in (*re_tested, row) if source.grade), None)
        if graded is None:
            raise ValueError(f"verdict {row.check_id} on {row.target} is reported and carries no severity")
        severities.append(graded)
    return min(severities, key=lambda severity: GRADES.index(severity.label))


def reported_production_answer(results, verdict, production) -> ProductionAnswer:
    """The production answer the report on `verdict` is published with.

    Each confirmed finding is re-tested at its own place, so a report that states another verdict's finding in that
    verdict's stead speaks for that place too: affected where any is, and safe only where every one is.
    """
    answers = [production_answer(results.rows, row, production) for row in _reported_together(results, verdict)]
    return min(answers, key=lambda answer: _REPORTED_PRODUCTION_ORDER.index(answer.status))


def production_answer(rows, source, production) -> ProductionAnswer:
    """The run's one answer about production for `source`, for every reader that states or publishes it."""
    if not production:
        return ProductionAnswer()
    speaking = production_status_rows(rows, source, production)
    if not speaking:
        nothing_there = production.unvalidated_reason(source.target)
        return ProductionAnswer(
            status=PROD_NOT_VALIDATED if nothing_there else "", reason=nothing_there or NOT_RE_TESTED
        )
    if len(speaking) > 1:
        return ProductionAnswer(reason=CONTRADICTORY_RE_TESTS, validations=speaking)
    status = prod_status_by_verdict(speaking[0].status)
    if speaking[0] is source:
        return ProductionAnswer(
            status=status, reason=UNSETTLED_ON_PRODUCTION if status == PROD_NOT_VALIDATED else ""
        )
    return ProductionAnswer(status=status, reason="" if status else UNREADABLE_RE_TEST, validations=speaking)


#: Prefixes the engine gives a verdict derived from another verdict, so its id names its source.
PRODVAL_PREFIX = "PRODVAL-"
FIX_COMMIT_PREFIX = "FIX-COMMIT"


def cited_evidence_seqs(evidence_seqs) -> tuple[int, ...]:
    """The activity sequence numbers a verdict cites, in the order it cited them.

    One reading of the field for every reader that asks it — the audit's evidence gate, the decision
    trace, the run report's step list, the agent-input projection and the agent-RESULT evidence check.

    `isdecimal` is the test, not `isdigit`: `'²'` passes the latter and then raises in `int`.
    """
    return tuple(int(token) for token in comma_values(evidence_seqs) if token.isdecimal())


def is_derived_check_id(check_id) -> bool:
    """Whether this id names a verdict derived from another rather than a source check's own.

    A derived verdict answers a different question about the same finding — production applicability,
    or whether a commit fixed it — so a reader asking about the check itself leaves them out.
    """
    return str(check_id or "").startswith((PRODVAL_PREFIX, FIX_COMMIT_PREFIX))


def is_production_validation(check_id) -> bool:
    """Whether this id names a verdict about the same check on the production asset."""
    return str(check_id or "").startswith(PRODVAL_PREFIX)


def production_validation_id(check_id) -> str:
    """The id a production-validation verdict carries for this source check."""
    return PRODVAL_PREFIX + str(check_id or "")


def source_check_id(check_id) -> str:
    """The source check an id names, which for a derived id is the check it was derived from."""
    return str(check_id or "").removeprefix(PRODVAL_PREFIX)


#: The same two rules expressed for the projection tables, so SQL and Python cannot select
#: different rows. `item` carries the fix-commit prefix too, because a fix-commit row is named by it.
_NOT_DERIVED_VERDICT_PREDICATES = (
    f"check_id NOT LIKE '{PRODVAL_PREFIX}%'",
    f"check_id NOT LIKE '{FIX_COMMIT_PREFIX}%'",
    f"item NOT LIKE '{FIX_COMMIT_PREFIX}%'",
)


def not_derived_verdict_sql(alias: str = "") -> str:
    """The derived-verdict exclusion, with `alias` on EVERY predicate rather than the first.

    A joined query must qualify all three or none: prefixing the rendered clause qualifies only what
    comes before its first `AND`, which reads correctly and is one column name away from ambiguous.
    """
    qualifier = f"{alias}." if alias else ""
    return " AND ".join(qualifier + predicate for predicate in _NOT_DERIVED_VERDICT_PREDICATES)


NOT_DERIVED_VERDICT_SQL = not_derived_verdict_sql()
#: A row's status as the audit left it: its ruling where it made one, else the status the check recorded.
AUDITED_STATUS_SQL = "COALESCE(NULLIF(audit_status,''),status)"
#: The audit's ruling on a row it cannot accept: no readable status, or nothing backs it. The recorded status
#: stays beside it.
UNVERIFIED_STATUS = "UNVERIFIED"
NOT_PRODUCTION_VALIDATION_SQL = f"check_id NOT LIKE '{PRODVAL_PREFIX}%'"


class CheckResultOwnershipConflict(ValueError):
    """A proposed replacement would discard another registered check's result."""


class CheckResultRevisionConflict(ValueError):
    """A publication was prepared against a result revision that is no longer current."""


def assigned_verdict_id(target: str, check_id: str) -> str:
    """Address one registered result slot on its exact asset, independently of its label or inputs."""
    if not check_id:
        raise ValueError("a verdict assignment needs a registered check_id")
    return _verdict_id("dast:verdict", target, check_id)


def labelled_verdict_id(target: str, item: str) -> str:
    """Address a row that names no registered work, by the label it does carry.

    One row of `check_results.json` is one result wherever it came from, so every row needs an
    address the index can hold. A row recorded before the engine registered its work has only its
    label, and collapsing those rows together would drop results from the board and the export.
    """
    return _verdict_id("dast:verdict-label", target, item) if item else ""


def _verdict_id(namespace: str, target: str, address: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([namespace, target, address], ensure_ascii=False)))


class CededSubject(ArtifactModel):
    """One subject a verdict examined and leaves to another verdict of the same run, which owns it."""

    subject: Text = Field(default="", description="The defect or question ceded, as this verdict examined it.")
    owner_verdict_id: Text = Field(
        default="", description="The `verdict_id` of the recorded verdict that owns it, exactly as the run "
        "recorded it — read it from the overlap this run supplied.",
    )
    #: The queue review's statement, never the check's: the owner's evidence shows this subject to be wrong.
    refuted: stated_by(bool) = Field(
        default=False, description="True when that verdict's evidence shows this subject to be no defect; the "
        "verdict ceding it is then challenged independently, and that ruling settles it.",
    )
    shown_by: stated_by(Text) = Field(
        default="", description="What shows it: the shared cause and place, or the evidence against the subject.",
    )
    #: The queue review job that stated the relation; blank on one the check stated itself.
    related_by: stated_by(Text) = Field(default="", description="The review that stated this relation.")


class RetestedAddress(ArtifactModel):
    """What a re-test saw at one address of the finding."""

    address: Text = Field(
        default="", description="Scheme, host and port, without a route, as in `https://shop.example`; each once.")
    #: Members rather than the enum, so the result schema states the values inline.
    status: Literal[*VERDICT_STATUSES] = Field(
        description="`safe` when no route there has the defect any more, `vuln` when at least one does, "
        "`inconclusive` when that could not be told.",
    )

    @staticmethod
    def together(rows) -> VerdictStatus | None:
        """What the addresses say about the finding as a whole, or None when none was checked: it is open while one
        has it, and gone only when every one was seen without it."""
        seen = {row.status for row in rows}
        return next((status for status in (VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE, VerdictStatus.SAFE)
                     if status in seen), None)


class RecordedCheckResult(ArtifactModel):
    #: `target`, `item` and `status` are what every reader identifies a verdict by. Blank by default, so a stored
    #: row lacking one still reads; `AuthoredCheckResult` requires them of an agent.
    target: Text = Field(default="", description="The asset this verdict is about — the host, not the program.")
    item: Text = Field(default="", description="Human-readable name of the check; not its identity or provenance.")
    status: Text = Field(default="", description="One of `vuln`, `safe`, `inconclusive`, `not-tested`.")
    hypothesis: Text = Field(default="", description="What the recorder expected to find, and why.")
    reasoning: Text = Field(
        default="",
        description="What was seen and what it means — the text a finding's report is written "
        "from. Passed through the credential redactor on the way in, which recognises "
        "the credentials store and tokens this system minted — not a secret the run "
        "obtained from the target.",
    )
    evidence_seqs: Text = Field(
        default="",
        description="Comma-separated activity sequence numbers whose commands and responses back this verdict. "
        "Empty only on `not-tested`.",
    )
    evidence_files: Text = Field(
        default="", description="Run-relative paths to captured responses, where a seq does not carry them."
    )
    check_id: Text = Field(
        default="",
        description="The engine-assigned registered result slot, or `PRODVAL-<registered-id>` "
        "for production validation. Copy the assignment exactly; inputs are provenance, not this identity.",
    )

    ceded: Rows[CededSubject] = Field(
        default=[], description="Subjects this verdict examined that another verdict of this run, recorded as "
        + " or ".join(f"`{status}`" for status in VERDICT_STATUSES)
        + ", already owns; an owner recorded with any other status is refused. This verdict's `status` is then "
        "decided by the subjects it does own, and its report leaves these to their owner.",
    )
    #: The queue review's statement, never the check's: a check settles its status by what it does own.
    left_to_report: stated_by(str | None) = Field(
        default=None, description="The defects and leads this verdict still has to report beside its `ceded` "
        "subjects, in words; empty when those are everything it found. Absent until a review stated it.",
    )

    #: Stated by a re-test alone, whose verdict is then still `vuln`.
    fixed_part: stated_by(Text, AgentContractName.RETEST) = Field(
        default="", description="What of the reported defect no longer works, when part of it still does. Blank when "
        "the fix closed nothing, and on any verdict but `vuln`.",
    )
    retested_addresses: stated_by(Rows[RetestedAddress], AgentContractName.RETEST) = Field(
        default=[], description="The addresses the defect was tried at, each with what was seen there.",
    )

    #: What a queue row and the finding's report both show; written once, by whoever settled the verdict.
    blocking_precondition: Bullets = Field(
        default=[], description=BLOCKING_PRECONDITION.format(verdict="an `inconclusive` verdict"))

    #: Whoever settles the verdict grades it; the report takes the grade from here (`reported_severity`).
    severity: stated_by(
        FindingSeverity | None, AgentContractName.CHECK, AgentContractName.PRODVAL, AgentContractName.RETEST,
    ) = Field(
        default=None, description="How bad the finding is where it was tested. An `inconclusive` verdict states "
        "`label` alone, as the realistic estimate should the defect be real. A production re-test states it only "
        "when the defect works there with another impact than the source verdict's, and then replaces that verdict's "
        "in the report. Absent on a `safe` verdict.",
    )

    @property
    def grade(self) -> str:
        """The severity label this verdict states, blank when it states none."""
        return self.severity.label if self.severity is not None else ""

    def matches_record_identity(self, other: RecordedCheckResult) -> bool:
        return bool(self.check_id) and self.target == other.target and self.check_id == other.check_id

    @property
    def wholly_ceded(self) -> bool:
        """Whether a review found that the ceded subjects are everything this verdict could report."""
        return bool(self.ceded) and self.left_to_report is not None and not self.left_to_report.strip()

    @property
    def is_derived(self) -> bool:
        """Whether this row was derived from another verdict, by the rule `NOT_DERIVED_VERDICT_SQL` selects by."""
        return is_derived_check_id(self.check_id) or str(self.item or "").startswith(FIX_COMMIT_PREFIX)

    @property
    def is_confirmed_finding(self) -> bool:
        """Whether this is a check's own confirmed finding rather than a result derived from one."""
        return self.status == VerdictStatus.VULN and not self.is_derived

    @property
    def states_a_finding(self) -> bool:
        """Whether this row alone gives a report something to say: a confirmed finding, or an inconclusive one
        that states what it expected or saw."""
        return self.is_confirmed_finding or (
            self.status == VerdictStatus.INCONCLUSIVE
            and not self.is_derived
            and bool(self.hypothesis.strip() or self.reasoning.strip())
        )

    @property
    def identity(self) -> str:
        """This row's result slot, or ``""`` when it names no registered work.

        Derived rather than stored, so a row written before the engine assigned identities resolves
        to the same slot a new one would.
        """
        if self.check_id:
            return assigned_verdict_id(self.target, self.check_id)
        return labelled_verdict_id(self.target, self.item)


def _stated(name: str):
    """The stored field `name`, without the default that lets a row on disk lack it."""
    return Field(description=RecordedCheckResult.model_fields[name].description)


def _vector_faults(severity: FindingSeverity | None) -> list[str]:
    return [] if severity and severity.cvss_vector.strip() else ["lacks the CVSS 3.1 vector in `severity.cvss_vector`"]


def settlement_faults(status, *, blocking_precondition, severity, graded) -> list[str]:
    """What settling a verdict as `status` lacks or contradicts; `graded` are the statuses its author grades."""
    faults = []
    stated = any(line.strip() for line in blocking_precondition)
    if stated != (status == VerdictStatus.INCONCLUSIVE):
        faults.append("states a `blocking_precondition`" if stated
                      else "lacks the `blocking_precondition` naming what was missing to settle it")
    if status in graded:
        if severity is None or not severity.label:
            faults.append(f"lacks a `severity.label` from {list(GRADES)}")
        if status == VerdictStatus.VULN:
            faults += _vector_faults(severity)
    return faults


_LEFT_OPEN = "Required of an `inconclusive` verdict: `label` alone, the realistic estimate should the defect be real. "


class AuthoredCheckResult(RecordedCheckResult):
    """A verdict as a check returns it: what a stored row may lack, its author must state."""

    #: The statuses this author grades; the verifier grades what a check confirms.
    graded: ClassVar[tuple[VerdictStatus, ...]] = (VerdictStatus.INCONCLUSIVE,)

    target: Text = Field(description="The `target` of this verdict's own `assignment.result_slots` entry.")
    item: Text = _stated("item")
    #: Members rather than the enum, so the result schema states the values inline.
    status: Literal[*VERDICT_STATUSES, *NON_VERDICT_STATUSES] = Field(
        description="`safe` is no answer when it rests on a callback and this job's channel could not have received "
        "one: that is `inconclusive`, naming the channel.")
    check_id: Text = _stated("check_id")
    evidence_seqs: Text = Field(
        description="Comma-separated sequence numbers of the activity log whose commands and responses back this "
        "verdict. Empty only on `not-tested`.")
    blocking_precondition: Bullets = _stated("blocking_precondition")
    severity: stated_by(FindingSeverity | None, AgentContractName.CHECK) = Field(
        description=_LEFT_OPEN + "No other verdict states it.")

    @model_validator(mode="after")
    def _holds_what_its_status_needs(self, info: ValidationInfo):
        if faults := [*self._own_faults(), *self._run_faults(answer_facts(info))]:
            raise ValueError(f"`{self.status}` " + "; and ".join(faults))
        return self

    def _own_faults(self) -> list[str]:
        return settlement_faults(self.status, blocking_precondition=self.blocking_precondition,
                                 severity=self.severity, graded=self.graded)

    def _run_faults(self, facts) -> list[str]:
        """What the run's own records say against this verdict."""
        if facts is None or self.status not in VERDICT_STATUSES:
            return []
        faults = []
        if fault := facts.evidence_fault(cited_evidence_seqs(self.evidence_seqs)):
            faults.append(f"{fault}, in `evidence_seqs`")
        if self.status == VerdictStatus.SAFE and (fault := facts.callback_fault()):
            faults.append(f"rests on a callback that did not arrive, while {fault}")
        return faults + facts.recorded_results.cede_faults(self)


class ProdvalCheckResult(AuthoredCheckResult):
    """A verdict on whether a finding of the tested stand reproduces on production."""

    graded: ClassVar[tuple[VerdictStatus, ...]] = ()

    item: Text = Field(description="The entry of `assignment.inputs` this verdict answers, word for word.")
    severity: stated_by(FindingSeverity | None, AgentContractName.PRODVAL) = Field(
        default=None, description="Stated only when the defect works here with another impact than the source "
        "verdict's, and then replaces that verdict's in the report: `label`, `cvss_vector` and `score`.")

    def _own_faults(self) -> list[str]:
        regraded = self.status == VerdictStatus.VULN and self.grade
        return super()._own_faults() + (_vector_faults(self.severity) if regraded else [])


class RetestCheckResult(AuthoredCheckResult):
    """A verdict on what is left of a reported finding."""

    graded: ClassVar[tuple[VerdictStatus, ...]] = (VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE)

    severity: stated_by(FindingSeverity | None, AgentContractName.RETEST) = Field(
        description="Required of a `vuln` verdict: `label`, `cvss_vector` and `score` of what "
        "still works. "
        + _LEFT_OPEN + "Absent on `safe`.")
    retested_addresses: stated_by(Rows[RetestedAddress], AgentContractName.RETEST) = Field(
        description="The addresses the defect was tried at, each once, with what was seen there. The "
        "verdict is `vuln` while one address has the defect, `inconclusive` while one could not be told, and `safe` "
        "only when every one is. Empty only on `inconclusive`.")

    def _own_faults(self) -> list[str]:
        faults = super()._own_faults()
        if self.fixed_part.strip() and self.status != VerdictStatus.VULN:
            faults.append("states a `fixed_part`: a partial fix leaves the defect `vuln`")
        named = [row.address.strip() for row in self.retested_addresses]
        if not all(named) or len(set(named)) != len(named):
            faults.append("does not name each of its `retested_addresses`, each once")
        together = RetestedAddress.together(self.retested_addresses)
        if together is None and self.status != VerdictStatus.INCONCLUSIVE:
            faults.append("names no address it checked in `retested_addresses`")
        if together is not None and together != self.status:
            faults.append(f"contradicts its `retested_addresses`, which say `{together}`")
        return faults


class CheckResultRevision(BaseModel):
    """An immutable verdict/trace pair retained when its owner publishes a new revision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    revision: int = Field(ge=1)
    verdict: RecordedCheckResult
    decision: DecisionTrace | None = None
    author: str = ""
    attempt: int = Field(default=0, ge=0)


class CheckResultPublication(BaseModel):
    """Host-owned metadata, outside the agent-authored verdict schema."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    revision: int = Field(ge=1)
    decision: DecisionTrace | None = None
    author: str = ""
    attempt: int = Field(default=0, ge=0)
    history: tuple[CheckResultRevision, ...] = ()


#: What the host records beside a verdict; no author states it.
HOST_OWNED_VERDICT_FIELDS = frozenset(("publication", "verdict_id", "finding_key"))


class PublishedCheckResult(RecordedCheckResult):
    verdict_id: str = ""
    finding_key: str = ""
    publication: CheckResultPublication | None = None

    @property
    def identity(self) -> str:
        return self.verdict_id or super().identity

    @property
    def revision(self) -> int:
        return self.publication.revision if self.publication is not None else 0

    @property
    def decision(self) -> DecisionTrace | None:
        """The white-box trace this result was published with, or None where it carries none."""
        return self.publication.decision if self.publication is not None else None

    def verdict(self) -> RecordedCheckResult:
        """Return only authored verdict data, never publication authority or revision history."""
        return RecordedCheckResult.model_validate(
            self.model_dump(mode="json", exclude_unset=True, exclude=HOST_OWNED_VERDICT_FIELDS)
        )


@dataclasses.dataclass(frozen=True)
class ResultAddress:
    """How a record outside `check_results.json` names the result it belongs to.

    `verdict_id` is the engine-assigned identity when the record carries one. `item` and `target`
    are the legacy address a record written before assignment still holds.
    """

    verdict_id: str = ""
    item: str = ""
    target: str = ""


class RecordedCheckResults:
    """Every row in `check_results.json`, in file order.

    Not an `ArtifactModel`: the artifact is a JSON array, not a mapping, so there is no field set for a
    field-based model to declare. `RootModel[list[RecordedCheckResult]]` was considered and rejected for
    `DecisionTraceSet`'s reason rather than a mechanical one: it would read `["junk"]` as one BLANK verdict row,
    which `indexing` then inserts into `check_results` and every counter counts, where `from_list`'s own
    `isinstance(row, dict)` drops it. Two secondary costs, neither of them the reason: a root model cannot be
    re-based on `ArtifactModel`, so the layer would gain a second base for one holder, and `replace` as written
    rebinds `self.rows`, which `frozen=True` refuses.
    """

    def __init__(self, rows=None):
        self.rows = list(rows or [])

    @classmethod
    def from_list(cls, payload):
        """The artifact's rows as this holder. A damaged payload reads as no verdicts; a holder is refused.

        Tolerating a non-list is deliberate and matches every reader of this artifact: a torn file counts
        as zero verdicts rather than stopping a run. An already-wrapped holder is the one input that must
        NOT be tolerated, because wrapping it would produce an EMPTY holder, and callers ask this whether
        a confirmed finding still owes a production verdict — so silence there reads as "owes nothing" and
        delivers the finding with no verdict. Refused here, at the one conversion this artifact has, so no
        reader needs its own guard.
        """
        if isinstance(payload, cls):
            msg = f"{cls.__name__}.from_list takes the artifact's rows, not an already-wrapped holder"
            raise ValueError(msg)
        if not isinstance(payload, list):
            return cls()
        return cls(rows=[PublishedCheckResult.model_validate(row) for row in payload if isinstance(row, dict)])

    def to_list(self):
        return [row.model_dump(mode="json", by_alias=True, exclude_unset=True) for row in self.rows]

    def counts_by_status(self):
        """How many verdicts the run recorded under each status. A blank status counts as none."""
        return dict(collections.Counter(row.status for row in self.rows if row.status))

    def tally(self) -> str:
        """The verdicts by status as one phrase, blank when there are none."""
        counts = ", ".join(f"{count} {status}" for status, count in sorted(self.counts_by_status().items()))
        return f"verdicts {counts}" if counts else ""

    def analysed_check_ids(self) -> tuple[str, ...]:
        """The distinct check ids these verdicts count as analysed, sorted.

        Only a row that reached a verdict counts. `not-tested` makes no claim — the audit counts and prints
        it apart from verdicts for that reason — so counting it would report an endpoint the run explicitly
        did not test as checked.
        """
        return tuple(sorted({row.check_id for row in self.rows if row.check_id and row.status in VERDICT_STATUSES}))

    def select(self, *, verdict_id="", target="", item=""):
        """Resolve an exact identity, or an unambiguous legacy label; never choose by file order."""
        matches = [
            row
            for row in self.rows
            if (not target or row.target == target) and (row.identity == verdict_id if verdict_id else row.item == item)
        ]
        if len(matches) > 1:
            raise ValueError("verdict label is ambiguous; select its engine-assigned verdict_id")
        return matches[0] if matches else None

    def cede_faults(self, verdict: RecordedCheckResult) -> list[str]:
        """Why `verdict` may not leave its `ceded` subjects to the owners it names.

        Each goes to another verdict recorded here that claims something: a `not-tested` owner would leave it to no
        one. Verdicts wholly ceded to each other would leave their finding with no report.
        """
        owners = list(dict.fromkeys(row.owner_verdict_id for row in verdict.ceded))
        held = {owner: self.select(verdict_id=owner) if owner else None for owner in owners}
        unusable = [owner for owner, row in held.items()
                    if row is None or owner == verdict.identity or row.status not in VERDICT_STATUSES]
        if unusable:
            return [f"cedes to {', '.join(map(repr, unusable))}, which this run has not recorded as another verdict "
                    f"with status {', '.join(VERDICT_STATUSES)}"]
        pending, reached = list(owners) if verdict.wholly_ceded else [], set()
        while pending:
            owner = pending.pop()
            if owner == verdict.identity:
                return [f"is wholly ceded to {', '.join(owners)}, which leads back to it, so nothing would be left "
                        "to report"]
            row = None if owner in reached else self.select(verdict_id=owner)
            reached.add(owner)
            if row is not None and row.wholly_ceded:
                pending.extend(ceded.owner_verdict_id for ceded in row.ceded)
        return []

    def source_verdicts(self) -> RecordedCheckResults:
        """Only the checks' own verdicts, without the results derived from them."""
        return RecordedCheckResults([row for row in self.rows if not row.is_derived])

    def reported_in(self, verdict: RecordedCheckResult) -> tuple[RecordedCheckResult, ...]:
        """The verdicts whose reports carry this one's finding; none when it states none.

        Itself, unless it is wholly ceded and other reports hold every subject it ceded. Read from the rows as they
        stand, so a verdict whose owner was cleared is reported again.
        """
        if not verdict.states_a_finding:
            return ()
        holders = {row.identity: row for _ceded, row in self.held_elsewhere(verdict)} if verdict.wholly_ceded else {}
        return tuple(holders.values()) or (verdict,)

    def _holders(self, ceded: CededSubject) -> tuple[RecordedCheckResult, ...]:
        """The verdicts whose reports carry one ceded subject; none when no report does.

        Its owner, or every verdict a wholly ceded owner left its own subjects to. A refuted subject has none:
        until a ruling settles it, it stays with the verdict that stated it.
        """
        owner = self.select(verdict_id=ceded.owner_verdict_id) if ceded.owner_verdict_id else None
        return self.reported_in(owner) if owner is not None and not ceded.refuted else ()

    def owes_report(self, verdict: RecordedCheckResult) -> bool:
        """Whether this run owes a report written from this verdict."""
        return any(row.identity == verdict.identity for row in self.reported_in(verdict))

    def written_up_in(self, verdict: RecordedCheckResult) -> tuple[RecordedCheckResult, ...]:
        """The other verdicts with no report of their own whose finding this one's report carries, alone or with others.

        One that left it only some subjects and still states a finding itself is not among them.
        """
        return tuple(
            source for source in self.rows if source.identity != verdict.identity
            and any(holder.identity == verdict.identity for holder in self.reported_in(source))
        )

    def held_elsewhere(self, verdict: RecordedCheckResult) -> tuple[tuple[CededSubject, RecordedCheckResult], ...]:
        """The subjects this verdict ceded that another verdict's report carries, each with that verdict.

        A wholly ceded verdict leaves all of them or none. When one has no report to go to, or would go to a report
        that claims less than this verdict does, the verdict is reported itself, and then it states everything.
        """
        held = [(ceded, self._holders(ceded)) for ceded in verdict.ceded]
        if verdict.wholly_ceded and not all(
            holders and all(row.is_confirmed_finding or not verdict.is_confirmed_finding for row in holders)
            for _ceded, holders in held
        ):
            return ()
        return tuple(
            (ceded, holder) for ceded, holders in held for holder in holders if holder.identity != verdict.identity
        )

    def received_from(self, verdict: RecordedCheckResult) -> tuple[tuple[RecordedCheckResult, tuple[str, ...]], ...]:
        """The verdicts that left subjects to this one's report, each with those subjects."""
        received = []
        for source in self.rows:
            if not source.states_a_finding:
                continue
            subjects = tuple(
                ceded.subject for ceded, holder in self.held_elsewhere(source) if holder.identity == verdict.identity
            )
            if subjects:
                received.append((source, subjects))
        return tuple(received)

    def refuted_by(self, verdict: RecordedCheckResult) -> tuple[RecordedCheckResult, ...]:
        """The verdicts whose evidence stands against this one's finding; none when it states no finding."""
        if not verdict.states_a_finding:
            return ()
        named = {ceded.owner_verdict_id for ceded in verdict.ceded if ceded.refuted}
        return tuple(row for row in self.rows if row.status in VERDICT_STATUSES and row.identity in named)

    def re_tested_by(self, check_id, item=None) -> tuple[RecordedCheckResult, ...]:
        """The verdicts a production re-test recorded under `check_id` answers for, or only those on `item`."""
        return tuple(
            row for row in self.rows
            if production_validation_id(row.check_id) == check_id and item in (None, row.item)
        )

    def identity_of(self, address: ResultAddress) -> str:
        """The one result this address names, or ``""`` when it names none or several.

        The single place that decides what a record outside this artifact belongs to. An
        engine-assigned identity resolves once this run holds that row; a legacy label resolves only
        while it names exactly one row, so an ambiguous label names nothing rather than a guess.
        """
        try:
            source = self.select(verdict_id=address.verdict_id, target=address.target, item=address.item)
        except ValueError:
            return ""
        return source.identity if source is not None else ""

    def same_result(self, one: ResultAddress, other: ResultAddress) -> bool:
        """Whether two addresses name one recorded result.

        Two addresses that each carry an assigned identity answer from those alone, so a binding
        survives rows this caller did not load. Otherwise the legacy address is resolved here, and an
        address naming no row — or several — matches nothing.
        """
        if one.verdict_id and other.verdict_id:
            return one.verdict_id == other.verdict_id
        resolved = self.identity_of(one)
        return bool(resolved) and resolved == self.identity_of(other)

    def replace(self, new_row: RecordedCheckResult) -> list[RecordedCheckResult]:
        """Replace only the owner's rows; refuse foreign ownership before any mutation."""
        superseded_rows = [row for row in self.rows if new_row.matches_record_identity(row)]
        if len(superseded_rows) > 1:
            raise CheckResultOwnershipConflict(
                f"registered verdict {new_row.check_id!r} on {new_row.target!r} names several rows; "
                "reconcile their identities before replacing any result"
            )
        self.rows = [row for row in self.rows if not new_row.matches_record_identity(row)] + [new_row]
        return superseded_rows
