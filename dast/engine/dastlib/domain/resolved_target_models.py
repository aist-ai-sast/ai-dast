"""The resolved-target run artifact and its rows.

``snapshot/resolved-target.json`` is assembled from a validated target spec, then read by change analysis,
indexing, reporting and audit long after the run. It belongs with the other artifact models: no I/O, no target
lookup, and tolerant reads for historical payloads. Target-spec validation lives separately in ``registry``.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Annotated, Any

from pydantic import AfterValidator, Field, field_serializer

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.domain_base import ArtifactModel, Count, Flag, Mapping, Rows, Text, Texts
from dastlib.domain.target_context_models import DependencyReference, SourceReference


def _without_blanks(paths: list[str]) -> list[str]:
    """A blank diff path means repository root, so malformed input must scope to nothing instead."""
    return [path for path in paths if path]


class TargetCapabilities(ArtifactModel):
    """Optional orchestrator capabilities captured at snapshot time.

    `scenario_type` defaults to blank rather than to a scenario. Which scenario a spec selects is
    ``scenarios.registry``'s answer and reaches this model as a resolved value; a default naming one would make
    this layer the second place that decides, and would read as a real answer in an artifact where the writer
    supplied none.
    """

    scenario_type: Text = ""
    has_source: Flag = False
    has_source_pin: Flag = False
    has_build: Flag = False
    has_aws: Flag = False
    has_prod_tier: Flag = False


class ResolvedTargetAuthMethod(ArtifactModel):
    """One authentication method descriptor, never the credential itself."""

    identifier: Text = Field(default="", alias="id")
    auth_type: Text = Field(default="", alias="type")
    note: Text = ""
    token_url: Text = ""
    authorize_url: Text = ""
    #: The asset whose address on this run's tier a `{host}` in either URL stands for.
    asset: Text = ""

    def on_tier(self, addresses) -> ResolvedTargetAuthMethod:
        """This method on a tier whose asset addresses are `addresses` (`host_scope.auth_urls_on_host`)."""
        return self.model_copy(update=host_scope_mod.auth_urls_on_host(self, addresses))


class ResolvedAccount(ArtifactModel):
    """One identity a run holds, by its credentials-store key — never its secret."""

    key: Text = ""
    privilege: Text = ""
    role: Text = ""
    primary: Flag = False


class ResolvedTargetSourcePin(ArtifactModel):
    """What the target spec declared about source pinning, not what runtime resolution found."""

    repo: Text = ""
    commit: Text = ""
    diff_paths: Annotated[Texts, AfterValidator(_without_blanks)] = Field(default_factory=list)
    #: Where the spec says the deployed commit is declared, passed on rather than read into.
    resolve_from: Any = None

    def reference_payload(self):
        return deepcopy(self.resolve_from)


class ResolvedTarget(ArtifactModel):
    """The immutable target identity and capabilities written into a run snapshot."""

    version: Count = 0
    run_id: Text = ""
    target_name: Text = ""
    generated_at: Text = ""
    run_type: Text = ""
    stand: Text = ""
    product_family: Text = ""
    tier: Text = ""
    #: The run's one host: the sole asset address, or the host an operator named outside every asset;
    #: empty for a run of several assets, whose hosts are `addresses`.
    target_host: Text = ""
    #: Asset id -> that asset's address on this run's tier, stand resolved: the assets this run is about.
    addresses: Mapping = Field(default_factory=dict)
    env_rules: Text = ""
    component_type: Text = ""
    description: Text = ""
    auth_methods: Rows[ResolvedTargetAuthMethod] = Field(default_factory=list)
    #: The external-store keys resolved by TargetSpec.account_key, including explicit credential_ref
    #: bindings. Rows the spec pins to another tier are absent.
    account_refs: Texts = Field(default_factory=list)
    #: Of those keys, the ones whose spec row DECLARES which principal it is. What `account_low` /
    #: `account_high` are selected by (the primary of a shared privilege), and what `accounts` hands a check
    #: that needs several principals, so it is told which is which rather than inferring it from list order.
    accounts: Rows[ResolvedAccount] = Field(default_factory=list)
    sources: Rows[SourceReference] = Field(default_factory=list)
    #: The repository identities this target is triggered by and published under, as
    #: `integration.repository_keys` declares them, primary first. A target declaring several publishes
    #: one section of findings per repository, and the consuming platform refuses a report naming a key
    #: its binding was not given — so the keys are frozen with the run rather than re-read from a spec
    #: that has since moved. The first is what a finding whose plan row names no repository is published
    #: under. Empty for a target the integration does not publish at all.
    repository_keys: Texts = Field(default_factory=list)
    source_pin: ResolvedTargetSourcePin = Field(default_factory=ResolvedTargetSourcePin)
    depends_on: Rows[DependencyReference] = Field(default_factory=list)
    #: Written when the target is resolved, in Phase 0 — before any setup runbook has run. So it never
    #: carries a BUILT artifact: that path exists only after the runbook produced it, and reaches a
    #: consumer as a fixture keyed by `record_key`, which is what the argument map reads. Empty until a
    #: producer for resolve-time dependency artifacts exists.
    resolved_dep_artifacts: Mapping = Field(default_factory=dict)
    capabilities: TargetCapabilities = Field(default_factory=TargetCapabilities)
    notes: Text = ""

    @field_serializer("source_pin")
    def _serialize_source_pin(self, source_pin: ResolvedTargetSourcePin):
        """Only what the spec declared, so an undeclared field is absent rather than an explicit null."""
        return source_pin.model_dump(by_alias=True, exclude_unset=True)


#: What every consumer of a resolved target receives, whatever subset it asked for: which asset, on
#: which stand, under which rules. Declared here because these are this model's fields — a packet
#: builder that kept its own copy would drift from the model the first time one was renamed. An agent
#: that had to ask for these would be one declaration away from not knowing what it is testing.
IDENTITY_FIELDS = ("stand", "run_type", "target_host", "env_rules", "component_type")
