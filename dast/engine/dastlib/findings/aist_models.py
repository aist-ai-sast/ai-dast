"""Models exposed by the AIST export facade."""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain import (
    aist_envelope as aist_envelope_mod,
    domain_base as domain_base_mod,
    finding_models as finding_models_mod,
)


class ExcludedFinding(BaseModel):
    """One finding the delivery left out: what it came from, when that is known, and why."""

    finding_ref: str | None = None
    check_id: str | None = None
    #: `ExclusionCode` values; a report written by an earlier version may hold one no longer issued.
    validation_codes: list[str]


class RunMetadata(BaseModel):
    """Run metadata embedded in an export envelope."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    target: str | None = None
    product_family: str | None = None
    tier: str | None = None
    run_type: str | None = None
    stand: str | None = None
    target_host: str | None = None
    source_commits: dict = Field(default_factory=dict)
    stand_selection: dict | None = None
    scan_started: str | None = None
    scan_finished: str | None = None
    coverage: dict = Field(default_factory=dict)
    token_usage: dict = Field(default_factory=dict)
    delivery_quality: str | None = None
    audit_state: str | None = None
    findings_complete: bool | None = None
    operator_actions_persisted: bool | None = None
    operator_actions: list | None = None
    operator_actions_total: int | None = None
    operator_actions_truncated: bool | None = None
    excluded_findings: list[ExcludedFinding] | None = None
    excluded_findings_total: int | None = None
    excluded_findings_truncated: bool | None = None

    @classmethod
    def of_report(cls, report) -> RunMetadata:
        """The metadata a report carries, its undeclared fields left out; `ValueError` when it carries none."""
        stored = report.get("dast_run_metadata") if isinstance(report, dict) else None
        if not isinstance(stored, dict):
            raise ValueError("terminal report metadata must be an object")
        return cls(**{key: value for key, value in stored.items() if key in cls.model_fields})

    def resolved_commit(self, repository):
        """This repository's revision, or "" when the run did not resolve one."""
        return str(self.source_commits.get(repository) or "")

    def repository_version(self, repository):
        """`repo@<12-character revision>`, or "" when the run resolved no revision for it."""
        commit = self.resolved_commit(repository)
        return f"{repository}@{commit[:12]}" if commit else ""

    def version_string(self):
        """The whole-run summary the flat envelope carries, over every repository with a revision."""
        versions = [self.repository_version(repository) for repository in sorted(self.source_commits)]
        return "; ".join(version for version in versions if version) or None

    def published_source_commits(self, repository_keys):
        """The revisions this envelope may carry: the declared keys the run resolved one for.

        The snapshot records a head for every repository the run reads, which is provenance. The
        envelope is the integration surface, and the consuming platform refuses a report carrying a
        repository its own binding was not given — so what travels is the declared intersection.
        """
        resolved = ((key, self.resolved_commit(key)) for key in repository_keys)
        return {key: commit for key, commit in resolved if commit}

@dataclass(frozen=True)
class ReportValidation:
    """Quality-aware validation used by finalization and gateway serialization."""

    schema_valid: bool
    findings_complete: bool
    audit_state: str
    source_verified: bool
    delivery_quality: str
    errors: tuple[str, ...] = ()

    @property
    def valid(self):
        return not self.errors and self.schema_valid


class GenericFinding(domain_base_mod.ArtifactModel):
    """One mechanically projected Generic Findings Import row."""

    title: str
    severity: str
    description: str
    item: str = ""
    target: str = ""
    check_id: str = ""
    prod_status: str | None = None
    impact: list | None = None
    mitigation: str | None = None
    steps_to_reproduce: list[finding_models_mod.ReproductionStep] | None = None
    blocking_precondition: list[str] | None = None
    references: list | None = None
    cwe: int | None = None
    vulnerability_ids: list[finding_models_mod.CveId] | None = None
    cvssv3: str | None = None
    cvssv3_score: float | None = None
    endpoints: list[finding_models_mod.FindingEndpoint] | None = None
    param: str | None = None
    payload: str | None = None
    service: str | None = None
    component_name: str | None = None
    component_version: str | None = None


GENERIC_FINDING_FIELDS = frozenset(GenericFinding.model_fields)

#: The finding shapes. Their part models are not listed: every reader of the declarations finds
#: them through the field that holds them, so a new part is declared in one place.
_FINDING_SHAPES = tuple(finding_models_mod.FINDING_BY_KIND.values())

#: Every envelope field a finding field declares it feeds. Asserted against `GENERIC_FINDING_FIELDS` at
#: import, because a declaration naming a field this model does not carry would pass every projection
#: test and then lose that finding at export under `UNDECLARED_FIELD` — the direction a NEW field breaks,
#: and the one the unfed-field test does not cover.
PUBLISHED_ENVELOPE_FIELDS = frozenset().union(
    *(
        aist_envelope_mod.published_sources(model)
        for model in _FINDING_SHAPES
    )
)
def refuse_fields_the_envelope_cannot_carry(published, declared=GENERIC_FINDING_FIELDS):
    """Raise when a finding field publishes to an envelope field the wire model does not carry.

    A function rather than a bare import-time comparison, so the refusal itself can be exercised: the
    comparison alone passes whether or not anything raises on it.
    """
    unsupported = set(published) - set(declared)
    if unsupported:
        raise TypeError(
            f"a finding field publishes to an envelope field GenericFinding does not declare: {sorted(unsupported)}"
        )


refuse_fields_the_envelope_cannot_carry(PUBLISHED_ENVELOPE_FIELDS)

#: Envelope field -> the width the platform stores it in, from the one declaration of each: the finding
#: fields that feed the envelope, and the identities the engine mints itself.
PUBLISHED_WIDTHS = {
    **aist_envelope_mod.declared_widths(*_FINDING_SHAPES),
    **aist_envelope_mod.ENGINE_WIDTHS,
}

# Preserve the facade's long-standing public class identities for repr/pickle consumers.
for _class in (RunMetadata, ReportValidation, GenericFinding):
    _class.__module__ = "dastlib.aist_export"
