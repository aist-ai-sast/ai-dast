"""Domain models for analysis artifacts."""

from __future__ import annotations

from typing import Annotated, Any, Literal, get_args

from pydantic import BeforeValidator, ConfigDict, Field

from dastlib.domain.answer_facts import CheckAsset
from dastlib.domain.domain_base import (
    ArtifactModel,
    OmitWhenBlank,
    Rows,
    Text,
    Texts,
    vocabulary_value,
)

#: What a run says about production — the one thing the program reads a cross-validated finding for.
#: `check_result_models.production_answer` measures it, and the published finding carries it.
ProdStatusValue = Literal["prod-vulnerable", "prod-safe", "prod-not-validated"]
PROD_STATUSES = get_args(ProdStatusValue)
#: The same three values under the names the rest of the engine spells them by, unpacked from the
#: declaration above so a module naming one cannot drift from it.
PROD_VULNERABLE, PROD_SAFE, PROD_NOT_VALIDATED = PROD_STATUSES


def as_prod_status(value: Any) -> Any:
    """Read a production verdict, normalising spacing and case but inventing nothing."""
    return vocabulary_value(value, PROD_STATUSES, str.lower)


ProdStatus = Annotated[ProdStatusValue | Literal[""], BeforeValidator(as_prod_status)]


def _as_seq(value: Any) -> int | str:
    """An activity seq as a number when it is one, a placeholder as itself, and anything else as no seq.

    A trace step cites either a numbered `activity.jsonl` entry or a marker like `—` for a step with no command
    behind it (a source review cites `file:line`, not a seq). The consumer is the report's white-box tab, which
    renders a step with a real seq as a deep link into that activity row and a marker as plain text — so a digit
    string has to become the number every other trace carries, and a marker has to survive as itself. The audit's
    adequacy gate reads `conclusion` and `flow[].why`, not the seq, so nothing here decides a verdict.

    Total, like `Text` and `Count`: a `dict`, a `list` or a non-integral number answers `""` rather than raising.
    Reading a trace may not raise — `reporting` and `indexing` do not catch it, so one malformed `seq` in one
    step would cost the whole `dast report` and `dast reindex` of that run.

    A `bool` answers `""` for the same reason `Count` refuses one: a flag written where a seq belongs would
    otherwise read as activity #1 and anchor the verdict to a command that has nothing to do with it.
    """
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value) if value.isdigit() else value
    return ""


#: `seq` is deliberately not `Count`: a placeholder is a legitimate value here, so coercing to a number would
#: erase the distinction the audit reads.
Seq = Annotated[int | str, BeforeValidator(_as_seq)]

# Trace provenance: hand-authored by the recording agent vs auto-derived by backfill.
ORIGIN_AUTHORED = "authored"
ORIGIN_SYNTHESIZED = "synthesized"

#: Every provenance a decision trace may declare, so the CLI offers the set this module defines.
ORIGINS = (ORIGIN_AUTHORED, ORIGIN_SYNTHESIZED)
_STATUS_WORDS = {"", "vuln", "safe", "inconclusive", "unverified", "not-tested"}


class DecisionFlowStep(ArtifactModel):
    # Offered to the author only, as `inadequacy_reasons` asks it of an explained verdict: stated in the schema, a
    # missing explanation is corrected at once and spends no refusal.
    model_config = ConfigDict(json_schema_extra={"required": ["why"]})

    seq: Annotated[Seq, Field(
        description="The activity sequence whose command and answer show this step; empty for a source reading, which "
        "`why` names by file and line.")] = ""
    why: Text = Field(default="", description="What this step proves for the verdict, and by which part of the answer.")
    #: `exclude_unset` alone would not omit it: `cmd_set_decision` builds every step naming every field, so an
    #: empty observation would start appearing in every step of every trace this engine records.
    observed: OmitWhenBlank[Text] = ""

    # Numeric authored sequence strings are normalized for report deep links.


class DecisionTrace(ArtifactModel):
    """What was tried, what it showed and why that settles the verdict."""

    model_config = ConfigDict(json_schema_extra={"required": ["flow", "conclusion"]})  # as `DecisionFlowStep`

    verdict: Text = Field(default="", description="The status the trace explains.")
    summary: Text = Field(default="", description="In a sentence or two, what was asked and how it was answered.")
    flow: Rows[DecisionFlowStep] = Field(
        default=[], description="The actions that led to the answer, in order, each with what it showed.")
    conclusion: Text = Field(default="", description="Why those answers settle the verdict; more than its status word.")
    #: The four above are written whenever the caller named them, empty or not: a `conclusion` present and empty
    #: is a trace the audit reads as inadequate, which is the finding. These two say nothing when blank.
    origin: OmitWhenBlank[Text] = ""
    ruled_out: OmitWhenBlank[Text] = ""

    def conclusion_is_degenerate(self):
        """True when the conclusion carries no information beyond the status word (e.g. '→ vuln')."""
        return self.conclusion.strip().lower() in _STATUS_WORDS

    def shown(self):
        """The trace as a page shows it: a conclusion that only repeats the status word is left out."""
        payload = self.model_dump(by_alias=True, exclude_unset=True)
        if self.conclusion_is_degenerate():
            payload.pop("conclusion", None)
        return payload

    def inadequacy_reasons(self):
        """Why this trace does not EXPLAIN a confirmed-vuln finding, one sentence per unmet condition.

        The reasons rather than the verdict, because every refusal built on this bar has to name what
        to fix: a caller that re-derived these conditions to word its own message would silently say
        nothing about a condition added here. Seq-anchoring is preferred but NOT required —
        source-review / white-box findings cite file:line, not an activity seq.
        """
        reasons = []
        if self.origin == ORIGIN_SYNTHESIZED:
            reasons.append("`origin` is `synthesized`, which marks a derived stub rather than an authored trace")
        if self.conclusion_is_degenerate():
            reasons.append("`conclusion` carries no more than the status word")
        if not any(step.why.strip() for step in self.flow):
            reasons.append("no `flow` step carries `why`, the reasoning that ties its evidence to the verdict")
        return tuple(reasons)

    def is_adequate_for_finding(self):
        """Whether this trace meets the mandatory-gate bar — nothing left unmet."""
        return not self.inadequacy_reasons()


class DecisionTraceSet:
    """Every trace in `decisions.json`, keyed by the verdict it explains.

    Not an `ArtifactModel`: the artifact is a mapping whose KEYS are verdict identities, not a fixed set of
    fields, so there is nothing for a field-based model to declare. It stays a plain holder over the traces it
    parses, and each trace is a model.

    `RootModel[dict[str, DecisionTrace]]` was considered and rejected: it would read `{"key": "junk"}` as an
    EMPTY trace under that key — a verdict present in the set with no explanation — where dropping the key
    leaves the audit reporting a missing trace, which is the finding. Its frozen config would also have to give
    way for `set`.
    """

    def __init__(self, traces=None):
        self.traces = dict(traces or {})

    @classmethod
    def from_dict(cls, payload):
        if not isinstance(payload, dict):
            return cls()
        return cls(
            traces={
                str(key): DecisionTrace.model_validate(value)
                for key, value in payload.items()
                if isinstance(value, dict)
            }
        )

    def to_dict(self):
        return {key: trace.model_dump(by_alias=True, exclude_unset=True) for key, trace in self.traces.items()}

    def get(self, key, default=None):
        return self.traces.get(key, default)

    def set(self, key, trace):
        self.traces[str(key)] = trace

    def items(self):
        return self.traces.items()


class SecurityRelevantChange(ArtifactModel):
    area: Text = ""
    change: Text = ""
    risk: Text = ""
    why: Text = ""


#: What of the asset a check driven by a change covers.
_CHANGED_SCOPE = (
    "What the change touched and the check covers: the route, such as `POST /orders/{id}/refund`, or the function.")


class PrioritizedCheck(ArtifactModel):
    asset: CheckAsset = ""
    skill: Text = ""
    scope: Text = Field(default="", description=_CHANGED_SCOPE)
    rationale: Text = ""


class ChangedEndpoint(ArtifactModel):
    """One endpoint added or whose auth/permission gate changed in the diff window.

    The EXHAUSTIVE delta (distinct from the judged, selective `prioritized_checks`): the change-analyst lists
    every changed endpoint here so plan-build materializes a change-driven row for each, and none is silently
    dropped when it falls outside the prioritized subset.
    """

    path: Text = ""
    #: A single method written as a bare string is accepted as a one-item list, because that is what an agent
    #: writes for a single-method endpoint and dropping it would lose the endpoint's method entirely.
    methods: Annotated[Texts, BeforeValidator(lambda v: [v] if isinstance(v, str) else v)] = []
    change_type: Text = ""  # "added" | "gate-changed"
    skill: Text = ""
    asset: CheckAsset = ""
    scope: Text = Field(default="", description=_CHANGED_SCOPE)
    source_ref: Text = ""


class ChangeAnalysis(ArtifactModel):
    summary: Text = ""
    security_relevant: Rows[SecurityRelevantChange] = []
    prioritized_checks: Rows[PrioritizedCheck] = []
    #: `cmd_set_analysis` writes this artifact from the change-analyst's payload through `model_dump`, so the
    #: written shape is this field's concern and not only the report's: an analysis naming no changed endpoint —
    #: explicitly `[]`, or a list whose entries were all malformed — carries no such key, as it did before this
    #: field was modelled.
    changed_endpoints: OmitWhenBlank[Rows[ChangedEndpoint]] = []
