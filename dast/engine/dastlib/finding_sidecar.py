"""The one reader of a finding report's GRADE, and the one severity vocabulary that grades it.

The payload beside a rendered report is what its writer held as typed fields, so every consumer that
needs the title, the grade or the production verdict reads it here rather than naming the model's keys
again: the triage board ranks on the grade, the integrator's run log announces it, and `/metrics` counts
by it, and three hand-rolled decoders reported three different grades for one report.

Which of the two shapes a payload is comes from a key only one of them carries, never from the report's
filename: a naming convention that changes leaves the discrimination silently wrong, where a renamed
field breaks the decode in one place.
"""

from __future__ import annotations

import dataclasses
import json
import os

from pydantic import ValidationError

from dastlib import report_tree
from dastlib.domain import finding_models as finding_models_mod
from dastlib.domain.check_result_models import RecordedCheckResults, ResultAddress

#: The grades a curated report may carry, worst first — the order the board ranks by. Declared on the
#: field that holds it (`finding_models.GRADES`) and re-exported here, which is where `aist_export`,
#: `metrics` and the board already read it from.
GRADES = finding_models_mod.GRADES

#: The bucket an inconclusive report is counted under, whatever its writer estimated, and what a report is
#: graded when it carries no grade of its own. Each is a distinct fact about the payload, so a reader can
#: tell an author's omission from a value nothing recognises and from a file this process could not read.
INCONCLUSIVE = "inconclusive"
UNGRADED = "ungraded"
UNRECOGNISED = "unknown"
UNREADABLE = "unreadable"

#: Every value `StoredFinding.grade` can hold.
ALL_GRADES = (*GRADES, INCONCLUSIVE, UNGRADED, UNRECOGNISED, UNREADABLE)


def published_text(finding):
    """The exact text a finding sidecar is published as.

    One recipe for the three writers, because the repair ledger hashes the bytes it expects the
    publisher to write: a second spelling of the indentation or of the trailing newline makes that
    hash describe a file nobody wrote.
    """
    return json.dumps(finding.model_dump(by_alias=True, exclude_unset=True), indent=2) + "\n"


@dataclasses.dataclass(frozen=True)
class StoredFinding:
    """One finding report as its own payload states it.

    `inconclusive` and `grade` are two facts, not one: an inconclusive report carries the writer's
    ESTIMATED grade, which is what the triage board ranks its queue by, while the counted bucket it belongs
    to is `inconclusive`. Folded into one field, either the board loses the estimate or the count loses the
    distinction.
    """

    base: str
    title: str
    inconclusive: bool
    grade: str
    score: str
    prod_status: str
    source_item: str
    asset: str = ""
    path: str = ""
    program: str = ""
    target_name: str = ""
    source_verdict_id: str = ""
    finding_key: str = ""

    @property
    def readable(self):
        """Whether the payload could be read at all. A caller that falls back asks this."""
        return self.grade != UNREADABLE

    @property
    def bucket(self):
        """The one value this report is counted under."""
        return INCONCLUSIVE if self.inconclusive else self.grade

    @property
    def severity(self):
        """The grade as one phrase: `Medium 6.5`, `inconclusive Medium`, `inconclusive`, `ungraded`.

        An estimate the vocabulary does not recognise reads as `inconclusive` alone rather than as a grade
        the report does not carry.
        """
        if self.inconclusive:
            return f"{INCONCLUSIVE} {self.grade}" if self.grade in GRADES else INCONCLUSIVE
        return " ".join(part for part in (self.grade, self.score) if part)


def _graded(finding, unreadable=()):
    """One finding's grade as one of `GRADES`, or `UNRECOGNISED`/`UNGRADED`.

    The finding says which of its fields holds the grade, so this reader never probes for a key. It
    already arrives normalised — the field's own type does that — and a value outside the vocabulary is
    named as unrecognised rather than published as though it were a grade, because this decoder also
    reads reports written before the write boundary refused them.
    """
    if type(finding).grade_path.split(".", 1)[0] in unreadable:
        return UNRECOGNISED
    authored = finding.authored_grade
    if not authored:
        return UNGRADED
    return authored if authored in GRADES else UNRECOGNISED


def decoded(shape, payload):
    """The finding this payload describes, plus the field names that had to be dropped to read it.

    A vocabulary field is a closed type, so a value outside it is refused rather than stored — which is
    what keeps a verdict from being written as a sentence. On the way back IN that refusal would cost
    the whole finding, and this layer's rule is that one bad field costs that field: the board keeps the
    row, and the dropped name is what lets a caller say the value was unrecognised rather than absent.
    Dropped by name taken from the error, so nothing is guessed about which field was unreadable.
    """
    try:
        return shape.model_validate(payload), ()
    except ValidationError as error:
        unreadable = {
            str(entry["loc"][0])
            for entry in error.errors()
            if entry.get("loc") and str(entry["loc"][0]) in payload
        }
        if not unreadable:
            raise
        return shape.model_validate({k: v for k, v in payload.items() if k not in unreadable}), tuple(
            sorted(unreadable)
        )


def read(path):
    """The finding stored at `path`, or a `StoredFinding` graded `UNREADABLE`.

    Never raises: a caller is a board rebuild, a scrape or a run's log line, and one bad artifact costs
    its own row rather than the whole page.
    """
    base = os.path.basename(str(path))
    base = base[: -len(".json")] if base.endswith(".json") else base
    program = os.path.basename(os.path.dirname(str(path)))
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict):
            raise ValueError("payload is not a mapping")
        if "severity_estimate" in payload:
            finding, unreadable = decoded(finding_models_mod.InconclusiveFinding, payload)
            return StoredFinding(
                base=base,
                title=str(finding.title or ""),
                inconclusive=True,
                grade=_graded(finding, unreadable),
                score="",
                prod_status=str(finding.prod_status or ""),
                source_item=str(finding.source_item or ""),
                source_verdict_id=str(finding.source_verdict_id or ""),
                finding_key=str(finding.finding_key or ""),
                asset=str(finding.asset or ""),
                path=str(path),
                program=program,
                target_name=str(finding.target or ""),
            )
        finding, unreadable = decoded(finding_models_mod.CuratedFinding, payload)
        return StoredFinding(
            base=base,
            title=str(finding.title or ""),
            inconclusive=False,
            grade=_graded(finding, unreadable),
            score=str(finding.severity.score or ""),
            prod_status=str(finding.prod_status or ""),
            source_item=str(finding.source_item or ""),
            source_verdict_id=str(finding.source_verdict_id or ""),
            finding_key=str(finding.finding_key or ""),
            asset=str(finding.asset or ""),
            path=str(path),
            program=program,
            target_name=str(finding.target or ""),
        )
    except (OSError, ValueError, TypeError, AttributeError):
        return StoredFinding(
            base=base,
            title="",
            inconclusive=False,
            grade=UNREADABLE,
            score="",
            prod_status="",
            source_item="",
            asset="",
            path=str(path),
            program=program,
        )


def for_run(reports_dir, run_id):
    """Every finding report one run stored, in the tree's own order."""
    return [read(path) for path in report_tree.run_finding_sidecars(reports_dir, run_id)]


def for_result_identity(stored_findings, *, item, target, verdict_id="", results=None):
    """Readable reports for one assigned result, including sidecars holding only a legacy address.

    `results` is the run's recorded verdicts, parsed once by the caller that asks about many results.
    """
    if not verdict_id:
        return tuple(
            finding
            for finding in stored_findings
            if finding.readable and finding.asset == target and finding.source_item == item
        )
    results = results if results is not None else RecordedCheckResults()
    assigned = ResultAddress(verdict_id=verdict_id, item=item, target=target)
    return tuple(
        finding
        for finding in stored_findings
        if finding.readable
        and results.same_result(
            assigned,
            ResultAddress(
                verdict_id=finding.source_verdict_id,
                item=finding.source_item,
                target=finding.asset or finding.target_name,
            ),
        )
    )
