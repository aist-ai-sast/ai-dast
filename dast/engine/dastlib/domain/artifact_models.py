"""Shared domain models for persisted artifacts."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AliasChoices,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    ValidationInfo,
    WithJsonSchema,
    model_validator,
)

from dastlib.domain.answer_facts import CheckAsset, answer_facts, require_asset_at
from dastlib.domain.authorship import stated_by
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.domain_base import (
    ArtifactModel,
    Bullets,
    EvidenceSeqs,
    Flag,
    Rows,
    Text,
)
from dastlib.domain.plan_models import PlanRowStatus
from dastlib.domain.queue_control_models import QueueRowStatus


class TrackerSyncStatus(StrEnum):
    """What a run knows about its tracker input, written to `artifacts/jira-known-issues.json`.

    `PARTIAL` and `FAILED` are degraded inputs the run carries, not an absent source — the stage that
    reads them holds either way and names which it was.

    `DISABLED` is the plan's own answer for a target whose tracker is switched off. `MISSING` is recorded by
    neither.
    """

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    MISSING = "missing"
    DISABLED = "disabled"

    @classmethod
    def usable(cls) -> tuple[TrackerSyncStatus, ...]:
        """The statuses whose issues a run may plan from, named once for every reader."""
        return (cls.COMPLETE, cls.PARTIAL)

    @classmethod
    def recorded_by_sync(cls) -> tuple[TrackerSyncStatus, ...]:
        """The statuses the sync itself writes into the artifact.

        Asked separately from the whole vocabulary because the sync writes neither of the other two: a
        reader that validates a recorded status by membership of the type would accept, from a damaged
        artifact, a word no sync can write, and report it as a degradation the stage may continue on.
        """
        return (cls.COMPLETE, cls.PARTIAL, cls.FAILED)


def _rows_named_by(key: str):
    """Rows where a scalar entry is the one thing it names.

    A discovery agent lists a proposed skill change as `"authn.md"` and a candidate as its title, which is the
    simple form the contracts allow — and the mapping this replaced handled it. Dropped instead, the row vanishes
    from the run index with nothing saying so.
    """

    def rows(value: Any) -> Any:
        # A non-list is handed on for `Rows` to answer `[]` for. Iterating it here would wrap a mapping's KEYS, or
        # a string's characters, as one phantom row each.
        if not isinstance(value, list):
            return value
        return [row if isinstance(row, dict) else {key: row} for row in value]

    return BeforeValidator(rows)


def _named_by(*keys: str, fallback: str) -> Any:
    """A `Field` taking the first of `keys` the payload carries, defaulting to `fallback`.

    The fallback is a label rather than a blank because every one of these becomes an index row's `item`, and a row
    with no name is a row nobody can look up. `AliasChoices` is the preference; `default` is what remains.
    """
    return Field(default=fallback, validation_alias=AliasChoices(*keys))


class Evidenced(ArtifactModel):
    """A row that cites the run's own activity for what it claims.

    Declared once and inherited, so every row type settled by measurement carries the same key in the same
    shape. Declared per row they drift, and the drift is silent in both directions: a row typed as text
    answers `""` for the list an agent wrote, and a row that declares nothing keeps the key raw as an
    extra — so the same spelling is lost on one sibling and kept on the next.
    """

    evidence_seqs: EvidenceSeqs = []


class DiscoveryCveCheck(Evidenced):
    identifier: Text = _named_by("id", "cve", fallback="item")
    status: Text = ""
    reason: Text = ""


class LeadStatus(StrEnum):
    """The status of one discovery lead, a `new_checks` row.

    Each member is spelled by the vocabulary that owns the same outcome: a lead the host should admit
    as a check is pending like a plan row, a lead settled by measurement carries its verdict, and a
    pending lead the host could not admit carries what its queue says of it. `DEFERRED_ROTATION` is read from
    stored artifacts only.
    """

    PENDING = PlanRowStatus.PENDING.value
    SAFE = VerdictStatus.SAFE.value
    VULN = VerdictStatus.VULN.value
    INCONCLUSIVE = VerdictStatus.INCONCLUSIVE.value
    NOT_TESTED = VerdictStatus.NOT_TESTED.value
    ADMISSION_REJECTED = QueueRowStatus.PROPOSAL_RETAINED.value
    DEFERRED_ROTATION = PlanRowStatus.DEFERRED_ROTATION.value

    @classmethod
    def agent_written(cls) -> tuple[LeadStatus, ...]:
        """The statuses a discovery result may give a lead."""
        return (cls.PENDING, cls.SAFE, cls.VULN, cls.INCONCLUSIVE, cls.NOT_TESTED)


#: A lead's status as an artifact holds it: a `LeadStatus` member, or the text a stored artifact recorded
#: outside that vocabulary, kept so the run stays readable. A discovery result is refused for the second kind
#: (`agent_execution_models.DiscoveryPayload`), and the schema an author is given offers only what it may write.
RecordedLeadStatus = Annotated[
    LeadStatus | Text,
    Field(union_mode="left_to_right"),
    WithJsonSchema({"type": "string", "enum": [status.value for status in LeadStatus.agent_written()]}),
]


#: What a proposed check's scope is, for every answer that proposes one.
CHECK_SCOPE = (
    "The one host or URL the check works on: an asset's address, not its id, and a route with its host and without "
    "a method before it.")


#: Which check it names, for the same answers.
CHECK_SKILL = "The check to run, by a name `dast job checks --run <run_id> --job <job_id>` lists."


class DiscoveryCheck(Evidenced):
    item: Text = _named_by("item", "check_id", fallback="item")
    status: RecordedLeadStatus = ""
    check_id: stated_by(Text) = ""
    skill: Text = Field(default="", description=CHECK_SKILL)
    scope: Text = Field(default="", description=CHECK_SCOPE)
    asset: CheckAsset = ""
    repository: Text = Field(
        default="", description="The one of `target.source_repositories` a source-reading lead reads.",
    )
    reason: Text = ""

    @model_validator(mode="after")
    def _is_about_what_it_works_on(self, info: ValidationInfo):
        require_asset_at(answer_facts(info), self.asset, self.scope)
        return self


class DiscoveryCandidate(ArtifactModel):
    item: Text = _named_by("item", "title", fallback="candidate")
    status: Text = _named_by("status", "verdict", fallback="candidate")
    detail: Text = _named_by("reasoning", "hypothesis", fallback="")


class DiscoverySkillGrowth(ArtifactModel):
    item: Text = _named_by("skill", "file", fallback="item")
    #: The row itself. The index shows a proposed skill change as JSON text, and rendering it is `indexing`'s own
    #: `json_text` — the same call it makes for every runbook record — rather than a renderer passed down into the
    #: model, which is what the mapping this replaced did.
    payload: Any = None

    @model_validator(mode="before")
    @classmethod
    def _keep_the_whole_row(cls, payload):
        """A row's own `payload` is the row, so the reader can render it without this module knowing how.

        Anything that is not a mapping is handed on unchanged: `Rows` accepts an already-built model as an entry, and
        this runs on those too.
        """
        if isinstance(payload, dict) and "payload" not in payload:
            return {**payload, "payload": payload}
        return payload


class DiscoverySecuritySignal(ArtifactModel):
    identifier: Text = _named_by("id", "signal_id", "resource", "package", "component", fallback="signal")
    provider: Text = ""
    source_tier: Text = ""
    source_account: Text = ""
    source_region: Text = ""
    resource: Text = ""
    package: Text = ""
    component: Text = ""
    known_version: Text = ""
    severity: Text = ""
    mapped_target_surface: Text = ""
    correlation_type: Text = ""
    validation_status: Text = ""


class DiscoverySignalCorrelation(ArtifactModel):
    signal_key: Text = _named_by("signal_key", "signal_id", "id", fallback="signal")
    target_surface: Text = _named_by("target_surface", "mapped_target_surface", fallback="")
    correlation_type: Text = ""
    rationale: Text = _named_by("rationale", "reason", fallback="")
    validation_status: Text = _named_by("validation_status", "status", fallback="")


class DiscoveryAdvisoryCorrelation(ArtifactModel):
    advisory_id: Text = _named_by("advisory_id", "id", fallback="advisory")
    advisory_source: Text = _named_by("advisory_source", "source", fallback="")
    subject: Text = _named_by("subject", "package", "component", fallback="")
    severity: Text = ""
    applicability: Text = _named_by("applicability", "status", fallback="")
    detail: Text = _named_by("detail", "reason", fallback="")


class DiscoveryValidationCandidate(ArtifactModel):
    item: Text = _named_by("item", "title", fallback="candidate")
    target_surface: Text = ""
    #: Blanks dropped on top of `Bullets`: `indexing` joins these into one detail string, where a blank entry shows
    #: as a stray separator — and `Bullets` first, because composing the filter straight onto `Texts` iterated a bare
    #: string into one entry per character, the phantom-row defect this module's own cases exist to prevent.
    source_signals: Annotated[Bullets, AfterValidator(lambda v: [x for x in v if x not in (None, "")])] = []
    status: Text = ""
    reason: Text = _named_by("reason", "rationale", fallback="")


def _fingerprint_rows(value: Any) -> Any:
    """A flat `component: version` mapping is the simple form the contracts allow; keep it as rows."""
    if isinstance(value, dict):
        return [{"component": key, "version": version} for key, version in value.items()]
    return value


class DiscoveryVersionFingerprint(Evidenced):
    #: One version this run established; `how` is the measurement that established it.
    component: Text = _named_by("component", "product", fallback="component")
    version: Text = ""
    asset: Text = Field(
        default="", description="Where the version was read: the part's key in `target.resolved.addresses`, the "
        "dependency's name, or the host. Blank when the target has one address.")
    revision: Text = ""
    how: Text = _named_by("how", "evidence", fallback="")


class DiscoveryArtifact(ArtifactModel):
    # Offered to the author only: an answer that leaves its questions out cannot be told from one that has none.
    model_config = ConfigDict(json_schema_extra={"required": ["new_checks"]})

    #: The versions this run established, one row each. A pool scenario establishes one per asset, so this is a
    #: sequence rather than a component-keyed mapping — which silently held nothing for a run that wrote rows.
    version_fingerprints: Annotated[Rows[DiscoveryVersionFingerprint], BeforeValidator(_fingerprint_rows)] = []
    cves_checked: Rows[DiscoveryCveCheck] = []
    new_checks: Rows[DiscoveryCheck] = []
    #: A session reports a candidate as a proposed check, which joins the run's waiting questions; so do the
    #: `validation_candidates` below.
    candidate_findings: stated_by(Annotated[Rows[DiscoveryCandidate], _rows_named_by("item")]) = []
    security_signals: Rows[DiscoverySecuritySignal] = []
    signal_correlations: Rows[DiscoverySignalCorrelation] = []
    advisory_correlations: Rows[DiscoveryAdvisoryCorrelation] = []
    validation_candidates: stated_by(Rows[DiscoveryValidationCandidate]) = []
    skill_growth: Annotated[Rows[DiscoverySkillGrowth], _rows_named_by("skill")] = []


class ReconObservation(ArtifactModel):
    """One Phase-0 observation, with a durable evidence handle rather than an ungrounded claim."""

    item: Text = _named_by("item", "surface", "title", fallback="observation")
    kind: Text = ""
    detail: Text = _named_by("detail", "reason", "summary", fallback="")
    evidence: Bullets = []


class ReconArtifact(ArtifactModel):
    """Investigative reconnaissance that feeds depth without impersonating the Phase-6 CVE sweep."""

    target: Text = ""
    summary: Text = ""
    observations: Rows[ReconObservation] = []
    candidate_surfaces: Annotated[Rows[DiscoveryCandidate], _rows_named_by("item")] = []
    anomalies: Annotated[Rows[DiscoveryCandidate], _rows_named_by("item")] = []
    evidence_files: Bullets = []
    next_hypotheses: Bullets = []

    def research_shortfall(self) -> str:
        """Why this artifact is not research a run may stand on, or `""` when it is.

        Asked where the artifact is published and where a job declaring it is settled, so the two
        cannot disagree about whether an empty file is research.
        """
        if not self.target:
            return "recon.target is required"
        if not (self.observations or self.candidate_surfaces or self.anomalies):
            return "recon must record observations, candidate_surfaces or anomalies; an empty file is not research"
        return ""


class CleanupDisposition(StrEnum):
    """What the Phase-9 closer did with one ledger resource. The one vocabulary every reader of a cleanup
    result asks — the closer's result, its verification at teardown, and what a person is told."""

    CLEANED = "cleaned"
    NOT_CREATED = "not-created"
    LEFT_STANDING = "left-standing"
    UNVERIFIED = "unverified"
    FAILED = "failed"

    @property
    def may_remain(self) -> bool:
        """Whether the resource may still exist after this outcome."""
        return self in (CleanupDisposition.LEFT_STANDING, CleanupDisposition.UNVERIFIED, CleanupDisposition.FAILED)

    @classmethod
    def agent_written(cls) -> tuple[CleanupDisposition, ...]:
        """The outcomes a closer may give a resource; the host records the others itself."""
        return (cls.CLEANED, cls.UNVERIFIED, cls.FAILED)


#: An outcome as a record holds it. The schema a closer is given offers only what it may write.
RecordedDisposition = Annotated[
    CleanupDisposition | Literal[""],
    WithJsonSchema({"type": "string", "enum": [outcome.value for outcome in CleanupDisposition.agent_written()]}),
]


class CleanupRow(ArtifactModel):
    """The outcome of closing one resource. What the resource is stays in the run's runbook."""

    # Offered to the author only, as `CloseResult` asks it of a completed close: stated in the schema, a missing
    # outcome is corrected at once and spends no refusal.
    model_config = ConfigDict(json_schema_extra={"required": ["resource", "outcome"]})

    resource: Text = Field(default="", description="The key the packet's `resources` row names it by.")
    ownership_verified: Flag = Field(
        default=False, description="Whether the run's marker was read on the resource again before it was removed. "
        "Required of `cleaned`.")
    action: Text = ""
    outcome: RecordedDisposition = Field(
        default="", description="cleaned: run-owned resource removed and its absence verified. "
        "unverified: run-owned resource NOT removed, because the access available to this run cannot remove "
        "it (read-only access, or a removal the provider refused for permission), cannot prove its state, or "
        "finds its run marker missing or not this run's — nothing was removed; a person settles it. "
        "failed: a removal was attempted and the resource's absence is not verified — still present, the "
        "removal errored for any reason other than a permission refusal, or its result is unknown. "
        "Empty is not a completed cleanup outcome.",
    )
    owner_account: Text = Field(
        default="", description="For a cloud resource, the provider account that owns it (an AWS account id), "
        "as observed rather than assumed. The host names the access a person needs from it.",
    )
    detail: Text = Field(default="", description="Required of `unverified`: what blocked the removal.")
    evidence_seqs: EvidenceSeqs = Field(
        default=[], description="Required of `cleaned` and `unverified`: the activity sequences this closing attempt "
        "recorded for the resource: the marker check, the removal and the post-check, or the access it tried.",
    )


class CleanupReport(ArtifactModel):
    """What the Phase-9 agent returns. The run, the job and every other resource are the host's to record."""

    #: Every row kept, not the tolerant `Rows`: a row it would drop is one the ledger then reads as
    #: having no outcome, which is a different failure from the one the closer made.
    resources: list[CleanupRow] = Field(
        default=[], description="One row for each entry of the packet's `resources`, and no other.")

    @model_validator(mode="after")
    def _each_resource_named_once(self):
        names = [row.resource for row in self.resources]
        if any(not name for name in names) or len(names) != len(set(names)):
            raise ValueError("cleanup resource names must be non-empty and unique")
        return self

    @property
    def complete(self) -> bool:
        """Every resource reached an outcome and no removal failed.

        Derived rather than authored: stated beside the rows, it is a second answer to the same question
        and the two can disagree.
        """
        return all(row.outcome and row.outcome != CleanupDisposition.FAILED for row in self.resources)


class RecordedCleanupRow(CleanupRow):
    """One outcome as the host keeps it: the closing attempt whose evidence proves it, and the id it was settled for."""

    attempt: StrictInt
    resource_id: Text = ""


class CleanupArtifact(CleanupReport):
    """The report as the run keeps it: every declared resource, and the closing job attempt it belongs to.

    Its identity is exact rather than tolerant: `version` and `attempt` must be the numbers themselves,
    because teardown verifies it was written by one closing job attempt and a coerced value would let
    another attempt's artifact pass as this one.
    """

    version: StrictInt = 1
    run_id: Text = ""
    job_id: Text = ""
    attempt: StrictInt = 0
    resources: list[RecordedCleanupRow] = []
