"""Domain models for findings and finding reports."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal, TypeVar, get_args

from jsonschema import Draft202012Validator
from pydantic import AfterValidator, BeforeValidator, Field, GetPydanticSchema, StringConstraints

from dastlib.domain import aist_envelope as aist_envelope_mod
from dastlib.domain.aist_envelope import ExclusionCode, Refusal, published
from dastlib.domain.analysis_models import ProdStatus
from dastlib.domain.authorship import stated_by
from dastlib.domain.domain_base import (
    ArtifactModel,
    Bullets,
    Count,
    Loose,
    OmitWhenBlank,
    Rows,
    Text,
    vocabulary_value,
)

#: A language tag whose blank means Python, which is what the citation renderer highlights by default.
Language = Annotated[Text, AfterValidator(lambda value: value or "python")]
CveId = Annotated[
    str,
    StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$", to_upper=True),
]


#: The grades a finding may carry, worst first — the order the board ranks by, declared as the closed
#: type itself so that a value outside it cannot be stored, and the tuple derived from the type so there
#: is no second copy. Reading stays survivable because `finding_sidecar.read` drops a field it cannot
#: read rather than the finding — which is also how a value this vocabulary does not contain is still
#: counted under `dast_findings{grade="unknown"}` instead of vanishing.
#: `finding_sidecar` re-exports the tuple for its readers.
GradeValue = Literal["Critical", "High", "Medium", "Low", "Info"]
GRADES = get_args(GradeValue)


def _as_grade(value):
    """Read an authored grade, normalising case and spacing but inventing nothing.

    A value this vocabulary does not contain is returned unchanged so the type refuses it, rather than
    this validator turning it into something the board would rank. Blank is a distinct answer: an author
    who assigned no grade.
    """
    return vocabulary_value(value, GRADES, str.title)


Grade = Annotated[GradeValue | Literal[""], BeforeValidator(_as_grade)]


class FindingSeverity(ArtifactModel):
    label: published(
        Grade,
        name="severity",
        max_chars=200,
        guidance="One grade from this field's vocabulary and nothing else. Qualifying prose stays in the verdict.",
    ) = ""
    #: `Any`, because a score is a number in a report an agent wrote and a string in an older one, and the report
    #: renderer prints whichever it finds rather than deciding.
    score: published(Any, name="cvssv3_score") = ""
    cvss_vector: published(
        Text,
        name="cvssv3",
        max_chars=117,
        guidance="The CVSS 3.1 vector string alone, such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`.",
    ) = ""


class ReproductionStep(ArtifactModel):
    """One reproduction step as its reader gets it."""

    action: Text = Field(default="", description="What this step does, in one short line.")
    request: Text = Field(
        default="", description="The command that performs the step, ready to paste into a shell and run: for an HTTP "
        "request a `curl` with the full URL, method, headers and body. Secrets are placeholders. Blank only where the "
        "step sends nothing.",
    )
    response: Text = Field(
        default="",
        description="What the target answered, as this command prints it: the decisive lines, ten at most, "
        "with secrets replaced by placeholders that say what they are. Blank where the evidence holds no answer to it.",
    )
    meaning: Text = Field(
        default="", description="What that answer means for the defect, in one short sentence. Blank when the answer "
        "is plain by itself.",
    )


class FindingStep(ReproductionStep):
    """A step with the logged commands that show it."""

    #: Activity sequence references tolerate scalar and list-shaped authored input.
    from_seqs: Loose = []


class FindingEvidence(ArtifactModel):
    label: Text = ""
    snippet: Text = ""


class FindingCitation(ArtifactModel):
    """A single source-review citation backing an inconclusive finding's reasoning."""

    file: Text = ""
    line: Text = ""
    function: Text = ""
    snippet: Text = ""
    language: Language = "python"
    why: Text = ""


class FindingSeqNote(ArtifactModel):
    """One evidence-trail row: a logged activity seq plus a one-line gloss of what it shows."""

    seq: Any = ""
    note: Text = ""


def _without_separator(separator):
    """Read an endpoint part written with the URL separator that part excludes.

    `/a/b` and `a/b` name one location, so which side of the separator the value starts on needs no
    judgement to settle. Settled on the field itself, where no write boundary can forget it, and where
    `integration_signal_errors` keeps refusing everything that does need judgement.
    """
    def parse(value):
        return value[1:] if isinstance(value, str) and value.startswith(separator) else value
    return parse


EndpointPath = Annotated[Text, BeforeValidator(_without_separator("/"))]
EndpointQuery = Annotated[Text, BeforeValidator(_without_separator("?"))]
EndpointFragment = Annotated[Text, BeforeValidator(_without_separator("#"))]

class FindingEndpoint(ArtifactModel):
    """One affected location in the shape accepted by AIST's standard GFI parser."""

    protocol: Text = ""
    host: Text = ""
    port: int | None = Field(default=None, ge=1, le=65535)
    path: EndpointPath = ""
    query: EndpointQuery = ""
    fragment: EndpointFragment = ""


class BaseFinding(ArtifactModel):
    """Fields shared by the two primary finding shapes and their AIST projection."""

    target: Text = ""
    title: published(
        Text,
        name="title",
        max_chars=511,
        guidance="What an attacker can do or what is broken, and in which component, in plain words. No URL.",
    ) = ""
    asset: Text = ""
    summary: published(
        Text,
        name="description",
        guidance="What is broken, who can use it and what causes it, in up to three short Markdown paragraphs "
        "for a developer who did not see the scan. It says whether production is affected when the run states it. "
        "Proof belongs in the steps and consequences in the impact.",
    ) = ""
    source_item: Text = ""
    source_verdict_id: OmitWhenBlank[Text] = ""
    finding_key: OmitWhenBlank[Text] = ""
    cwe: published(OmitWhenBlank[Count], name="cwe") = 0
    vulnerability_ids: published(OmitWhenBlank[list[CveId]], name="vulnerability_ids") = []
    endpoints: published(OmitWhenBlank[Rows[FindingEndpoint]], name="endpoints") = []
    param: published(
        OmitWhenBlank[Text],
        name="param",
        guidance="The exact parameter name the defect is reached through.",
    ) = ""
    payload: published(
        OmitWhenBlank[Text],
        name="payload",
        guidance="The exact value that reproduces the defect, with secrets replaced by placeholders.",
    ) = ""
    service: published(
        OmitWhenBlank[Text],
        name="service",
        max_chars=200,
        guidance="The service or protocol the affected component answers on.",
    ) = ""
    component_name: published(
        OmitWhenBlank[Text],
        name="component_name",
        max_chars=500,
        guidance="The affected component's name or source path.",
    ) = ""
    component_version: published(
        OmitWhenBlank[Text],
        name="component_version",
        max_chars=100,
        guidance="The version or revision identifier alone, such as `4.6.0` or `origin/<branch> @ 88b6e8dfccd2`. "
        "Abbreviate a revision to twelve characters; the full value is published in the run's own "
        "`source_commits`. How the revision was established, how a deployed build differs from a pinned one, "
        "and why no version is available are prose and stay in the verdict.",
    ) = ""

    #: Where this shape's author writes its grade, dotted from the finding. Declared beside the value
    #: the shape answers with, so a reader asks the shape for either and no caller carries its own
    #: spelling; a reader that needs the model field takes this path's first segment.
    grade_path: ClassVar[str] = ""

    @property
    def authored_grade(self):
        """The grade this finding's author assigned, blank until they assign one.

        Which field holds it is decided by the shape, so every reader asks the shape instead of probing
        for a key: a settled severity and an estimate are the same fact about how bad the finding is.
        """
        return ""

    @staticmethod
    def graded(severity: FindingSeverity) -> dict[str, Any]:
        """The fields in which this shape states `severity`."""
        raise NotImplementedError

    @staticmethod
    def taken_from(verdict) -> dict[str, Any]:
        """The fields this shape takes from its source verdict as they stand there."""
        del verdict
        return {}


class ReportKind(StrEnum):
    """Which of the two reports a finding is written up as.

    The source verdict's status decides it, never the report's writer. Declared beside the two models it
    chooses between, so the agent result's discriminator, the export's
    model table and the projections that branch on it name one vocabulary instead of four spellings.
    """

    CURATED = "curated"
    INCONCLUSIVE = "inconclusive"


class CuratedFinding(BaseFinding):
    grade_path: ClassVar[str] = "severity.label"
    severity: FindingSeverity = Field(default_factory=FindingSeverity)
    impact: published(
        Bullets, name="impact", guidance="One consequence per bullet, opening with a short bold label."
    ) = []
    steps: published(Rows[FindingStep], name="steps_to_reproduce") = []
    evidence: Rows[FindingEvidence] = []
    prod_status: stated_by(ProdStatus) = ""
    remediation: published(
        Text,
        name="mitigation",
        guidance="A Markdown list of the changes to make, the one that closes the hole first, each opening with a "
        "short bold label.",
    ) = ""
    references: published(Bullets, name="references") = []

    @property
    def authored_grade(self):
        return self.severity.label

    @staticmethod
    def graded(severity):
        return {"severity": severity}


class InconclusiveFinding(BaseFinding):
    """A source-confirmed-but-not-live-verified finding, curated for a standalone report.

    Distinct from CuratedFinding (status=vuln): carries confidence and the blocking
    precondition instead of a settled severity+remediation, and splits reproduction into an
    environment-setup tier (Part A) and a vulnerability-repro tier (Part B) so what's genuinely
    concrete (from this run's evidence) is never blurred with what still needs discovering.
    """

    confidence: Text = ""
    severity_estimate: published(
        Grade,
        name="severity",
        max_chars=200,
        guidance="One grade from this field's vocabulary and nothing else, as the realistic estimate.",
    ) = ""
    pinned_commit: Text = ""
    #: Named for the fact it holds rather than for prose about it. A field called `note` invites a
    #: sentence, and a sentence here says nothing about production at all, because only this
    #: vocabulary's three values reach the envelope.
    prod_status: stated_by(ProdStatus) = ""
    business_impact: published(
        Bullets,
        name="impact",
        guidance="One consequence per bullet, opening with a short bold label, and only consequences the reasoning "
        "states.",
    ) = []
    #: The source verdict's own field; see `taken_from`.
    blocking_precondition: published(stated_by(Bullets), name="blocking_precondition") = []
    setup_steps: published(Rows[FindingStep], name="steps_to_reproduce") = []
    repro_steps: published(Rows[FindingStep], name="steps_to_reproduce") = []
    citations: Rows[FindingCitation] = []
    #: The steps of the source verdict's decision trace; see `taken_from`.
    evidence_trail: stated_by(Rows[FindingSeqNote]) = []
    #: The engine's own ids, for overlap between reports. Not published: they name nothing a client can open.
    related_finding_ids: Bullets = []
    related_note: Text = ""

    grade_path: ClassVar[str] = "severity_estimate"

    @property
    def authored_grade(self):
        return self.severity_estimate

    @staticmethod
    def graded(severity):
        return {"severity_estimate": severity.label}

    @staticmethod
    def taken_from(verdict):
        steps = verdict.decision.flow if verdict.decision else ()
        return {
            "blocking_precondition": verdict.blocking_precondition,
            "evidence_trail": [FindingSeqNote(seq=step.seq, note=step.why) for step in steps],
        }


#: The model each kind of report is written as.
FINDING_BY_KIND = {ReportKind.CURATED: CuratedFinding, ReportKind.INCONCLUSIVE: InconclusiveFinding}


def authored_vocabulary_errors(finding: BaseFinding) -> tuple[str, ...]:
    """Refusals for a finding being AUTHORED, one rule per constraint and both shapes at once.

    Separate from `integration_signal_errors` because that runs in both directions: the export calls it
    on a sidecar already published, where refusing a value costs the whole finding and nobody is left to
    correct it — the export drops the unrecognised field instead. This runs only where a writer is still
    there to answer, so an authored value outside a vocabulary comes back as a correction.
    """
    errors = []
    # A grade is a required column, so a blank one is refused here with every value outside the
    # vocabulary: left in, the export drops the finding into `excluded_findings`, where no author is
    # left to fill it. The refusal names the field this shape's author writes, because that is the name
    # they can act on. A production verdict is required only where there is production to verdict on,
    # so a blank one is an answer and its own closed type refuses anything else at validation.
    if finding.authored_grade not in GRADES:
        errors.append(
            f"{type(finding).grade_path} {finding.authored_grade!r} must be one of {list(GRADES)} — "
            "write the grade alone; what qualifies it stays in the verdict"
        )
    # A value the consuming platform cannot store refuses the whole report at import, so it is caught
    # here, where the author is still in session to shorten it.
    errors.extend(aist_envelope_mod.authored_width_errors(finding))
    return tuple(errors)


_REQUIRED_TEXTS = ("target", "title", "asset", "summary", "source_item")
_ENDPOINT_TEXTS = ("protocol", "host")

#: What a primary finding must carry, each rule with the code a finding that breaks it is left out under.
_PRIMARY_FINDING_RULES = (
    *(
        (ExclusionCode.MISSING_REQUIRED_FIELD, {"description": f"finding requires a nonblank {name}",
              "required": [name], "properties": {name: {"type": "string", "minLength": 1}}})
        for name in _REQUIRED_TEXTS
    ),
    (ExclusionCode.INVALID_FIELD_VALUE,
     {"description": "cwe must be a nonnegative integer",
      "properties": {"cwe": {"type": "integer", "minimum": 0}}}),
    (ExclusionCode.MISSING_REQUIRED_FIELD,
     {"description": "finding requires a primary cwe or at least one CVE vulnerability_id",
      "anyOf": [
          {"required": ["cwe"], "properties": {"cwe": {"type": "integer", "minimum": 1}}},
          {"required": ["vulnerability_ids"],
           "properties": {"vulnerability_ids": {"type": "array", "minItems": 1}}},
      ]}),
    (ExclusionCode.MISSING_REQUIRED_FIELD,
     {"description": "component_version requires component_name",
      "if": {"required": ["component_version"],
             "properties": {"component_version": {"type": "string", "minLength": 1}}},
      "then": {"required": ["component_name"],
               "properties": {"component_name": {"type": "string", "minLength": 1}}}}),
    (ExclusionCode.MISSING_REQUIRED_FIELD,
     {"description": "finding requires endpoints or both service and component_name",
      "anyOf": [
          {"required": ["endpoints"], "properties": {"endpoints": {"type": "array", "minItems": 1}}},
          {"required": ["service", "component_name"],
           "properties": {name: {"type": "string", "minLength": 1}
                          for name in ("service", "component_name")}},
      ]}),
    (ExclusionCode.MISSING_REQUIRED_FIELD,
     {"description": "each endpoint requires a nonblank protocol and host",
      "properties": {"endpoints": {"type": "array", "items": {
          "type": "object", "allOf": [{"required": list(_ENDPOINT_TEXTS),
              "properties": {name: {"type": "string", "minLength": 1} for name in _ENDPOINT_TEXTS}}],
      }}}}),
)

#: The publication requirements are also the authored schema. Stored artifact models stay tolerant;
#: the same rules are applied when writing, repairing and exporting a primary finding.
_PRIMARY_FINDING_SCHEMA = {"type": "object", "allOf": [rule for _code, rule in _PRIMARY_FINDING_RULES]}


_Finding = TypeVar("_Finding", bound=BaseFinding)
AuthoredFinding = Annotated[_Finding, GetPydanticSchema(
    get_pydantic_json_schema=lambda schema, handler: {"allOf": [handler(schema), _PRIMARY_FINDING_SCHEMA]},
)]


def _blank_texts(payload):
    """The required texts that hold only whitespace, which the schema's minimum length lets through."""
    rows = [("$", payload, _REQUIRED_TEXTS)]
    rows += [(f"$.endpoints[{index}]", row, _ENDPOINT_TEXTS)
             for index, row in enumerate(payload.get("endpoints") or ()) if isinstance(row, dict)]
    for path, row, names in rows:
        for name in names:
            text = row.get(name)
            if isinstance(text, str) and text.isspace():
                yield Refusal(
                    f"finding requires a nonblank {name} ({path}.{name})", ExclusionCode.MISSING_REQUIRED_FIELD)


def integration_signal_errors(finding: BaseFinding) -> tuple[Refusal, ...]:
    """Validate the same primary-finding requirements advertised to the author."""
    payload = finding.model_dump(mode="json")
    return (*_blank_texts(payload), *(
        Refusal(f"{rule['description']} ({error.json_path})", code)
        for code, rule in _PRIMARY_FINDING_RULES
        for error in Draft202012Validator(rule).iter_errors(payload)
    ))
