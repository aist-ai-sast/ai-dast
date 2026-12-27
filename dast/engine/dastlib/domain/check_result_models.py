"""Domain models for check results."""

from __future__ import annotations

import collections
import dataclasses
import json
import uuid
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain.analysis_models import (
    PROD_NOT_VALIDATED,
    PROD_SAFE,
    PROD_VULNERABLE,
    DecisionTrace,
    ProdStatus,
)
from dastlib.domain.domain_base import ArtifactModel, Rows, Text, comma_values


class VerdictStatus(StrEnum):
    """What one recorded result claims about its asset.

    `NOT_TESTED` makes no claim, so nothing may read it as an answer: the audit holds it to no
    evidence requirement, coverage does not count it as analysed, and the regression cooldown does
    not let it rest a finding that was never actually re-tested.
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
NOT_PRODUCTION_VALIDATION_SQL = f"check_id NOT LIKE '{PRODVAL_PREFIX}%'"
IS_PRODUCTION_VALIDATION_SQL = f"check_id LIKE '{PRODVAL_PREFIX}%'"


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

    def matches_record_identity(self, other: RecordedCheckResult) -> bool:
        return bool(self.check_id) and self.target == other.target and self.check_id == other.check_id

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


class AuthoredCheckResult(RecordedCheckResult):
    """A verdict as an agent returns it: what a stored row may lack, its author must state."""

    target: Text = _stated("target")
    item: Text = _stated("item")
    #: Members rather than the enum, so the result schema states the values inline.
    status: Literal[*VERDICT_STATUSES, *NON_VERDICT_STATUSES] = _stated("status")
    check_id: Text = _stated("check_id")
    evidence_seqs: Text = _stated("evidence_seqs")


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
            self.model_dump(mode="json", exclude_unset=True, exclude={"publication", "verdict_id", "finding_key"})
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

    def source_verdicts(self) -> RecordedCheckResults:
        """Only the checks' own verdicts, without the results derived from them."""
        return RecordedCheckResults([row for row in self.rows if not is_derived_check_id(row.check_id)])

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
