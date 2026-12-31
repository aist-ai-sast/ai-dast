"""Validated models for target specifications."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal, get_args, get_type_hints

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.file_models import FileName
from dastlib.domain.git_ref import valid_git_ref
from dastlib.domain.plan_models import PlanSection
from dastlib.domain.stand_models import DEFAULT_STAND_PRIORITY
from dastlib.domain.target_context_models import EnvRules, UnavailablePolicy
from dastlib.names import is_plain_name
from dastlib.source_archives import SourceArchive


class CheckUnreadable(ValueError):
    """A check whose own declaration cannot be read, so where it may be placed cannot be answered.

    Raised by the `check_names_host` resolver a caller supplies; `placement_problems` reports it as a
    problem naming the check, because a validator answers problems and never stops on one.
    """


def model_problems(error, label):
    """A pydantic refusal as `label: location: message` rows — the one shape a spec author reads.

    Naming the fields, rather than counting them, is what lets an author fix the block. Declared in
    the lowest spec module, because both the whole-spec validator and the per-block accessors render
    a refusal and a reader must not have to tell two spellings apart.
    """
    return [
        f"{label}: {'/'.join(str(part) for part in detail['loc']) or '(root)'}: {detail['msg']}"
        for detail in error.errors(include_url=False)
    ]


class SourcePinMethod(StrEnum):
    """How a pin entry reads its repository's deployed commit.

    `COMMITTED_FILE` is the entry that names a file in the tree rather than a deployed stand, and so
    is never declared as `method:` — it is what `resolution_method()` answers for a `resolve_from`
    entry, so every reader has one vocabulary for the whole set.
    """

    VERSION_ENDPOINT = "version-endpoint"
    BRANCH_TIP = "branch-tip"
    COMMITTED_FILE = "committed-file"


class StandInventoryResolver(StrEnum):
    """Where a dynamic-inventory target's candidate stands come from."""

    DEPLOYED_STANDS = "deployed-stands"
    LOCAL_BUILD = "local-build"


#: The labels a version endpoint may name the deployed commit with, in precedence order, used when
#: a pin entry declares no `commit_label` of its own. A body carrying none of them leaves the commit
#: unresolved and the pin refuses.
COMMIT_LABELS = ("commit", "sha", "revision")


ComponentType = Literal[
    "api-backend",
    "spa-frontend",
    "relay",
    "auth-service",
    "server",
    "mobile-client",
    "desktop-client",
    "network-perimeter",
]
def _identifier(value: str, *, label: str) -> str:
    if not value:
        raise ValueError(f"{label} must be non-empty")
    if value[0] == "-" or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789-" for character in value):
        raise ValueError(f"{label} may contain only lowercase letters, digits and hyphens")
    return value


def check_name(label: str):
    """A declared check name, refused unless it is the bare identifier a packet builder can look up.

    One validator for every section that names a check: a padded name resolves everywhere and binds
    nowhere, because each resolver strips before looking a check up while the packet builder keys a
    row's methodology text by the row's raw value, so `" cors "` arms clean and then refuses the job.
    """

    def validate(value: str) -> str:
        return _identifier(value, label=label) if value else value

    return AfterValidator(validate)


def _stand_identifier(value: str, *, label: str, max_length: int) -> str:
    if not is_plain_name(value, marks="._-", longest=max_length):
        raise ValueError(f"{label} is not a valid identifier")
    return value


def _unique(values: list[str], *, label: str) -> list[str]:
    if len(values) != len(set(values)):
        raise ValueError(f"{label} must contain unique values")
    return values


class _RejectUnexpectedNullsModel(BaseModel):
    """Keep JSON Schema's distinction between an omitted property and an explicit null."""

    _nullable_fields: ClassVar[frozenset[str]] = frozenset()

    @classmethod
    def __get_pydantic_json_schema__(cls, core_schema, handler):
        schema = handler(core_schema)
        for name, field in schema.get("properties", {}).items():
            if name in cls._nullable_fields:
                continue
            if "anyOf" in field:
                field["anyOf"] = [option for option in field["anyOf"] if option.get("type") != "null"]
            if field.get("default", ...) is None:
                del field["default"]
        return schema

    @model_validator(mode="before")
    @classmethod
    def _reject_unexpected_nulls(cls, payload):
        if not isinstance(payload, dict):
            return payload
        unexpected = sorted(
            field_name
            for field_name in cls.model_fields
            if field_name in payload and payload[field_name] is None and field_name not in cls._nullable_fields
        )
        if unexpected:
            raise ValueError("must not be null: " + ", ".join(unexpected))
        return payload


class StrictClosedSpecModel(_RejectUnexpectedNullsModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, validate_default=True)


class OpenSpecModel(_RejectUnexpectedNullsModel):
    model_config = ConfigDict(extra="allow", frozen=True, strict=True, validate_default=True)


class AwsDiscovery(OpenSpecModel):
    cluster_glob: str | None = None
    regions: list[str] = Field(default_factory=list)
    version_service: str | None = None
    image_repo: str | None = None


class EnvironmentTier(StrictClosedSpecModel):
    aws_profile: str | None = None
    stands: list[str] | None = None
    #: Lax for the reason `SourcePin.method` states: the spec carries the YAML string `EnvRules` names.
    rules: EnvRules | None = Field(default=None, strict=False)
    note: str | None = None

    @field_validator("stands")
    @classmethod
    def _valid_stands(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        if not value:
            raise ValueError("stands must contain at least one value")
        for stand in value:
            _stand_identifier(stand, label="stand", max_length=64)
        return _unique(value, label="stands")


class Environments(OpenSpecModel):
    __pydantic_extra__: dict[str, EnvironmentTier] = Field(init=False)

    default_tier: str | None = None
    aws_discovery: AwsDiscovery | None = None

    @classmethod
    def tier_model(cls):
        """The model each declared tier is, read from this class's own declaration of its tiers."""
        return get_args(get_type_hints(cls)["__pydantic_extra__"])[1]

    def tiers(self) -> dict:
        """Every declared tier by name, metadata keys excluded."""
        return dict(self.__pydantic_extra__ or {})


#: The one placeholder an address may carry: the stand a run of a multi-stand tier resolves.
STAND_PLACEHOLDER = "{stand}"
def _names_a_host(value: str) -> bool:
    """Whether a declared value is unpadded and names a host — the test every host-bearing field shares."""
    return bool(value.strip()) and value == value.strip() and host_scope_mod.normalize_host(value) is not None


def _valid_address(value: str, *, label: str) -> str:
    """An address is a URL, a host name or an IP/CIDR, optionally templated on `{stand}`."""
    probe = value.replace(STAND_PLACEHOLDER, "stand")
    if "{" in probe or "}" in probe or not _names_a_host(probe):
        raise ValueError(f"{label} {value!r} is not an address (a URL, host or IP; `{STAND_PLACEHOLDER}` only)")
    return value


class DeployedEnvironmentTier(EnvironmentTier):
    """A tier of a deployed product: where each of the target's assets lives on it, and its rules.

    An asset with no address here is not part of this tier, so a run of the tier neither tests it nor
    holds it inside its boundary.
    """

    addresses: dict[str, str] = Field(default_factory=dict)

    @field_validator("addresses")
    @classmethod
    def _valid_addresses(cls, value: dict[str, str]) -> dict[str, str]:
        for asset, address in value.items():
            _identifier(asset, label="addresses asset id")
            _valid_address(address, label=f"addresses.{asset}")
        return value


class DeployedEnvironments(Environments):
    __pydantic_extra__: dict[str, DeployedEnvironmentTier] = Field(init=False)


class AuthMethod(OpenSpecModel):
    #: `client_id` is the OAuth client a password grant is driven with — a property of the product's own
    #: authorisation server, so it is declared here rather than assumed by whatever drives the grant.
    id: str
    type: str
    token_url: str | None = None
    authorize_url: str | None = None
    client_id: str | None = None
    #: The asset whose address a `{host}` in `token_url` / `authorize_url` stands for on the tested tier.
    asset: str | None = None
    note: str | None = None

    def names_host(self) -> bool:
        """Whether this method's URLs are templated on the tested asset's host."""
        return any(host_scope_mod.HOST_PLACEHOLDER in str(getattr(self, name) or "")
                   for name in host_scope_mod.AUTH_URL_FIELDS)

    def on_tier(self, addresses) -> AuthMethod:
        """This method on a tier whose asset addresses are `addresses` (`host_scope.auth_urls_on_host`)."""
        return self.model_copy(update=host_scope_mod.auth_urls_on_host(self, addresses))


class AccountPrivilege(StrEnum):
    """The privilege a spec account row declares, which `account_low` / `account_high` resolve by."""

    LOW = "low"
    HIGH = "high"


class AccountProvisioning(StrEnum):
    """Who brings a spec account into being: the run itself, or the operator."""

    SELF_SERVICE = "self-service"
    OPERATOR_SUPPLIED = "operator-supplied"


class AccountScope(StrEnum):
    """Whether a spec account's credential key is per environment or one for the whole target."""

    ENVIRONMENT = "environment"
    TARGET = "target"


class AuthAccount(OpenSpecModel):
    #: `tier` names the environment this account exists in; a row without one applies to whichever
    #: tier a run resolves. `scope: target` opts out of environment scope entirely, for an account
    #: that is not an object on the tested environment (a cloud login a VMS run binds a server with).
    #: `privilege` is what a check's `account_low` / `account_high` select on, and it is a closed set
    #: for the same reason `scope` is: the model is `extra="allow"`, so a free-form field would let
    #: `Low` or `priviledge:` validate clean, bind nothing, and settle every authenticated row of that
    #: target as unperformable — coverage lost to a typo, with the plan reading like a decision.
    #: `role` stays free prose for a human; this one is read by the engine.
    #: `provisioning` says whether a run may create this account when its key is absent from the store.
    #: `self-service` (the default) means a run CAN provision it — a missing key is a Phase-1
    #: provisioning job and, unfilled, a precondition failure. `operator-supplied` means it cannot be
    #: self-registered (admin-managed, 2FA, an SSO cookie the operator captures): a missing key is not a
    #: provisioning job. A required account blocks launch; an optional account leaves dependent checks inconclusive.
    #: Closed for the same reason `privilege`/`scope` are: `extra="allow"`, so a free-form value would
    #: validate clean, bind nothing, and silently restore provision-or-die for the row it meant to exempt.
    ref: str
    credential_ref: str | None = Field(
        default=None, min_length=1,
        description="Exact existing key in the installation credential store. When supplied, it overrides "
        "the legacy ref@environment (or target-scoped ref) naming convention; values stay outside the target.",
    )
    role: str | None = None
    #: Members as `Literal`s throughout this row, so the published spec schema states the values inline.
    privilege: Literal[AccountPrivilege.LOW, AccountPrivilege.HIGH] | None = None
    provisioning: Literal[AccountProvisioning.SELF_SERVICE, AccountProvisioning.OPERATOR_SUPPLIED] | None = None
    required: bool = Field(
        default=False,
        description="The run requires this account. Missing operator-supplied credentials block launch; "
        "self-service accounts already require successful Phase 1 provisioning. "
        "False preserves explicitly degraded coverage for optional operator-supplied accounts.",
    )
    description: str | None = None
    provisioned: dict | None = None
    tier: str | None = None
    scope: Literal[AccountScope.ENVIRONMENT, AccountScope.TARGET] | None = None
    #: Where a tier holds several accounts of one `privilege` (two tenants for a cross-tenant check), the
    #: one `account_low` / `account_high` bind; every account still reaches a check through `accounts`.
    primary: bool = False


class Auth(OpenSpecModel):
    methods: list[AuthMethod] = Field(default_factory=list)
    accounts: list[AuthAccount] = Field(default_factory=list)
    setup: str | None = Field(
        default=None, min_length=1,
        description="Target-relative Phase 1 account provisioning runbook: role/tenant requirements, "
        "registration or access acquisition, and login/identity verification.",
    )
    note: str | None = None


class SourceEntry(OpenSpecModel):
    repo: str | None = Field(default=None, min_length=1)
    artifact: str | None = Field(default=None, min_length=1)
    path: str
    role: str
    archive: SourceArchive | None = None

    @model_validator(mode="after")
    def _one_identity(self):
        identities = {"repo", "artifact"} & self.model_fields_set
        if len(identities) != 1:
            raise ValueError("source must name exactly one of repo or artifact")
        if self.archive is not None and not self.artifact:
            raise ValueError("an archive source must name an artifact")
        if self.archive is not None:
            TypeAdapter(FileName).validate_python(self.artifact)
        return self


class SourcePinReference(OpenSpecModel):
    repo: str | None = None
    file: str | None = None
    at: str | None = None


class SourcePin(OpenSpecModel):
    #: `strict=False`, as on every enum field here: the spec declares the value as the YAML string
    #: the enum names, and the model is otherwise strict.
    method: SourcePinMethod | None = Field(default=None, strict=False)
    repo: str | None = None
    endpoint: str | None = None
    #: The asset whose address on the tested tier a version endpoint hangs off.
    asset: str | None = None
    #: The name the endpoint's body carries the deployed commit under; the engine's own precedence
    #: list serves an entry that declares none.
    commit_label: str | None = None
    branch: str | None = None
    note: str | None = None
    resolve_from: SourcePinReference | None = None
    resolve_pattern: str | None = None
    diff_paths: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _entry_names_the_repository_it_pins(self):
        """An entry with no `repo` pins nothing: every resolver refuses it and no reader can name it."""
        if not self.repo:
            raise ValueError("source_pin entry must name the repository it pins (repo)")
        return self

    @field_validator("branch")
    @classmethod
    def _branch_is_a_git_ref(cls, value):
        """This branch reaches git in argument position, so it is held to what a ref may be."""
        if value is not None and not valid_git_ref(value):
            raise ValueError("branch must be a valid git ref")
        return value

    @field_validator("method", mode="before")
    @classmethod
    def _method_is_one_a_spec_may_declare(cls, value):
        """Refuse before the enum coerces, so the refusal names only what a spec may write.

        `committed-file` is a resolution outcome, not a declaration: letting the enum answer here
        would offer an author a value this model then rejects.
        """
        declarable = tuple(m for m in SourcePinMethod if m is not SourcePinMethod.COMMITTED_FILE)
        if value is not None and value not in declarable:
            raise ValueError(f"must be one of {', '.join(declarable)} (use resolve_from for a file)")
        return value

    def resolution_method(self) -> SourcePinMethod:
        """How this entry reads its deployed commit; version-endpoint when it declares no method,
        and committed-file when it names a file in the tree instead of a deployed stand."""
        if self.method is not None:
            return self.method
        if self.resolve_from or self.resolve_pattern:
            return SourcePinMethod.COMMITTED_FILE
        return SourcePinMethod.VERSION_ENDPOINT

    def commit_labels(self) -> tuple[str, ...]:
        """The labels this entry's version body may name the commit under, in precedence order."""
        return (self.commit_label,) if self.commit_label else COMMIT_LABELS


class IntegrationParameters(StrictClosedSpecModel):
    parameter_schema: dict = Field(alias="schema")
    defaults: dict


class StaticStand(StrictClosedSpecModel):
    id: str
    labels: dict[str, str]
    source_commits: dict[str, str] = Field(default_factory=dict)
    priority: int = Field(default=DEFAULT_STAND_PRIORITY, ge=0, le=100000)

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        return _stand_identifier(value, label="stand id", max_length=128)

    @field_validator("source_commits")
    @classmethod
    def _valid_commits(cls, value: dict[str, str]) -> dict[str, str]:
        # Whether a stand owes commits depends on whether its scenario is triggered by one, which
        # `target_validation` knows and this field does not.
        hexadecimal = set("0123456789abcdef")
        invalid = [commit for commit in value.values() if len(commit) != 40 or set(commit) - hexadecimal]
        if invalid:
            raise ValueError("source_commits values must be lowercase 40-character commits")
        return value


class DynamicInventory(StrictClosedSpecModel):
    tier: str = Field(min_length=1)
    resolver: StandInventoryResolver = Field(strict=False)
    commit_repo: str | None = None
    default_labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("commit_repo")
    @classmethod
    def _valid_commit_repo(cls, value: str | None) -> str | None:
        if value is not None:
            _stand_identifier(value, label="commit_repo", max_length=128)
        return value


class StandInventorySource(StrEnum):
    """Where a target's candidate stands are declared."""

    STATIC = "static"
    DYNAMIC = "dynamic"


class Inventory(StrictClosedSpecModel):
    source: StandInventorySource = Field(strict=False)
    dynamic: DynamicInventory | None = None
    stands: list[StaticStand] | None = None

    @model_validator(mode="after")
    def _inventory_declares_its_source(self):
        if self.source is StandInventorySource.STATIC and "stands" not in self.model_fields_set:
            raise ValueError("static inventory must declare stands")
        if self.source is StandInventorySource.DYNAMIC and "dynamic" not in self.model_fields_set:
            raise ValueError("dynamic inventory must declare dynamic")
        return self


class Eligibility(StrictClosedSpecModel):
    required_labels: dict[str, str]
    denied_labels: dict[str, list[str]]

    @field_validator("required_labels")
    @classmethod
    def _required_labels_not_empty(cls, value: dict[str, str]) -> dict[str, str]:
        if not value:
            raise ValueError("required_labels must not be empty")
        return value

    @field_validator("denied_labels")
    @classmethod
    def _denied_values_are_nonempty_and_unique(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for label, denied in value.items():
            if not denied:
                raise ValueError(f"denied_labels.{label} must not be empty")
            _unique(denied, label=f"denied_labels.{label}")
        return value


class Autonomous(StrictClosedSpecModel):
    enabled: bool
    inventory: Inventory | None = None
    eligibility: Eligibility | None = None

    # Whether an enabled autonomous block owes an inventory and an eligibility policy depends on the SCENARIO
    # — one with no stands has no pool to declare — and on whether the spec declares a pool anyway. This layer
    # can ask neither: the scenario is an upward import, and a field validator sees one field. The requirement
    # is stated in `registry.targets._integration_capability_problems`, which has both answers.


class IntegrationScenario(StrEnum):
    """What an integrator may launch on a target that offers it."""

    AUTONOMOUS = "autonomous"


class Integration(StrictClosedSpecModel):
    DISPLAY_NAME_LIMIT: ClassVar[int] = 255

    enabled: bool
    scenarios: list[Annotated[IntegrationScenario, Field(strict=False)]] | None = None
    # Optional for the same reason, and checked in the same place: a repository key answers which commit
    # caused a run, so only a scenario whose runs a commit can cause owes one. The first key is the target's
    # primary repository — the one a stand's deployed commit is read for, and the one a finding is published
    # under when nothing names another.
    repository_keys: list[str] | None = None
    display_name: str | None = Field(default=None, min_length=1, max_length=DISPLAY_NAME_LIMIT)
    # Optional here for the reason `Autonomous` gives for its own children: what an ENABLED
    # integration owes is a completeness rule, enforced where the scenario is in hand —
    # `target_catalog` refuses a missing parameter contract, and `target_validation` refuses an
    # integration that offers the autonomous scenario with no `autonomous` block. Required here, a
    # reader asking only what `enabled` says would be refused for a sibling it never reads.
    parameters: IntegrationParameters | None = None
    autonomous: Autonomous | None = None

    def catalog_display_name(self, *, name, description):
        """Preserve existing short labels; an unbounded description is not a catalog name."""
        return self.display_name or (
            description if description and len(description) <= self.DISPLAY_NAME_LIMIT else name
        )

    @field_validator("repository_keys")
    @classmethod
    def _valid_repository_keys(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        for key in value:
            _stand_identifier(key, label="repository_keys", max_length=128)
        return _unique(value, label="repository_keys")

    @field_validator("scenarios")
    @classmethod
    def _unique_scenarios(cls, value: list[str] | None) -> list[str] | None:
        return _unique(value, label="scenarios") if value is not None else None

    @model_validator(mode="after")
    def _enabled_integration_has_a_scenario(self):
        if self.enabled and not self.scenarios:
            raise ValueError("enabled integration must declare at least one scenario")
        return self


class Dependency(OpenSpecModel):
    # The retired schema required these keys but deliberately placed no type constraint on either.
    _nullable_fields = frozenset({"target", "why"})

    target: Any
    why: Any
    #: What the run does when this dependency stops answering and its `setup`, where it has one, did not bring it back.
    on_unavailable: UnavailablePolicy = Field(default=UnavailablePolicy.CONTINUE, strict=False)
    #: The run starts and goes on without it, so nothing asks whether it still serves.
    optional: bool = False

    @model_validator(mode="after")
    def _an_optional_dependency_holds_no_run(self):
        if self.optional and self.on_unavailable.traits.holds_the_run:
            raise ValueError("a dependency with `on_unavailable: pause` cannot be `optional`")
        return self


class RequiredCheck(OpenSpecModel):
    id: str
    skill: Annotated[str, check_name("required_checks skill")]
    scope: str | None = None
    #: Which of this target's source repositories the row is about. A target naming one repository needs
    #: no answer here; one naming several uses this to bind the checkout a source-reading check reads and
    #: to place the row's findings in the export's section for that repository.
    repository: str | None = None


class ExploreCheck(StrictClosedSpecModel):
    #: The plan row id this menu entry is worked under, stable across runs because the rotation and the
    #: verdict history are keyed on it.
    id: str = Field(min_length=1)
    skill: Annotated[str, check_name("explore skill")]
    scope: str


class Asset(StrictClosedSpecModel):
    """One component of a deployed product, and the checks owed to it on whichever tier it is tested.

    Its address belongs to the tier (`environments.<tier>.addresses`); what is tested on it does not, so
    the floor of a component deployed on several tiers is declared once.
    """

    id: str
    required_checks: list[RequiredCheck] = Field(default_factory=list)
    explore: list[ExploreCheck] = Field(default_factory=list)
    note: str | None = None

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        return _identifier(value, label="asset id")


def _valid_exclusion(value: str) -> str:
    """An excluded host, IP/CIDR, or `*.domain` naming every host below that domain."""
    if not _names_a_host(value):
        raise ValueError(f"exclude {value!r} is not a host, IP/CIDR or `*.domain` pattern")
    return value


class History(OpenSpecModel):
    # These were the former schema's only explicitly nullable properties.
    _nullable_fields = frozenset({"last_image", "last_commit"})

    last_image: str | None = None
    last_commit: str | None = None


class Build(OpenSpecModel):
    setup: str | None = Field(
        default=None,
        description="Target-relative runbook for scan Phase 3 environment preparation, including "
        "fixtures and dependencies. Applies to blackbox targets too, even without a source build.",
    )


class Checks(StrictClosedSpecModel):
    """How many checks one run of this target populates, and what it does when the target stops answering.

    Declared on the base spec because every scenario populates a worklist. `max_per_run` is a target's own
    override of the organisation default (`org.yaml` `checks.max_per_run`); absent, that default — and
    failing it, the engine's built-in — applies. A single run overrides both through its
    `integration.parameters` `max_per_run` launch parameter.
    """

    #: The ceiling on the checks one run populates in total — floor, exploration, change-driven and
    #: discovery leads together. The limit outranks the floor: overflow, floor rows included, waits
    #: for a later run, whose plan derives the rows again.
    max_per_run: int | None = Field(default=None, ge=1)
    #: `pause` holds the whole queue until an operator resumes it. For a target the tests themselves can take
    #: down, or one that a person has to bring back.
    on_target_unavailable: UnavailablePolicy = Field(default=UnavailablePolicy.CONTINUE, strict=False)


class TrackerAssets(StrictClosedSpecModel):
    """Names a target's Jira queries use to bind issues to the tested surface."""

    include_resolved_hosts: bool = True
    include_selected_assets: bool = False
    aliases: list[str] = Field(default_factory=list)

    @field_validator("aliases")
    @classmethod
    def _unique_nonempty_aliases(cls, value: list[str]) -> list[str]:
        if any(not alias.strip() for alias in value):
            raise ValueError("tracker.assets.aliases must not contain blank values")
        return _unique(value, label="tracker.assets.aliases")


class TrackerQueryPurpose(StrEnum):
    """What a run may use one tracker query's issues for.

    Declared once: the spec pins the field, the sync records it per match and the CLI filters by it, so
    a value spelled at any of those is one nothing else can name.
    """

    DEDUP = "dedup"


class TrackerQuery(StrictClosedSpecModel):
    """One reviewed JQL query and what the run may use its results for."""

    id: str
    #: `strict=False` on the ITEM for the reason `SourcePinMethod` and `StandInventoryResolver` carry it
    #: on their fields: a spec writes the value, and a strict enum would refuse the string every YAML
    #: file holds. On the list it would relax the list and leave each entry strict.
    purposes: list[Annotated[TrackerQueryPurpose, Field(strict=False)]]
    require_asset_match: bool = False
    jql: str = Field(min_length=1)

    @classmethod
    def armed(cls, stored) -> TrackerQuery:
        """A query as a run's armed spec holds it: admitted at its launch, so not judged by today's rules."""
        return cls.model_construct(id=str(stored.get("id") or ""), purposes=list(stored.get("purposes") or ()),
                                   jql=str(stored.get("jql") or ""))

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        return _identifier(value, label="tracker query id")

    @field_validator("purposes")
    @classmethod
    def _valid_purposes(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("tracker query purposes must not be empty")
        return _unique(value, label="tracker query purposes")

    @model_validator(mode="after")
    def _asset_bound_query_carries_its_clauses(self):
        if self.require_asset_match and "${asset_clause}" not in self.jql:
            raise ValueError("an asset-bounded tracker query must contain ${asset_clause}")
        if self.require_asset_match and "${key_clause}" not in self.jql:
            raise ValueError("an asset-bounded tracker query must contain ${key_clause}")
        return self


class TrackerPublication(StrictClosedSpecModel):
    project_key: str = Field(min_length=1)
    issue_type_id: str

    @field_validator("issue_type_id")
    @classmethod
    def _is_the_tracker_s_number(cls, value):
        if not (value.isascii() and value.isdecimal()):
            raise ValueError("must be the tracker's own number of the issue type")
        return value


class TargetTracker(StrictClosedSpecModel):
    enabled: bool = True
    assets: TrackerAssets = Field(default_factory=TrackerAssets)
    queries: list[TrackerQuery] = Field(min_length=1)
    publication: TrackerPublication | None = None

    @field_validator("queries")
    @classmethod
    def _valid_queries(cls, value: list[TrackerQuery]) -> list[TrackerQuery]:
        _unique([query.id for query in value], label="tracker query ids")
        return value

    @model_validator(mode="after")
    def _enabled_tracker_has_an_asset_source(self):
        if (
            self.enabled
            and not self.assets.include_resolved_hosts
            and not self.assets.include_selected_assets
            and not self.assets.aliases
        ):
            raise ValueError(
                "an enabled tracker must resolve asset terms from the run's resolved hosts, selected assets, or aliases"
            )
        return self


class BaseTargetSpec(StrictClosedSpecModel):
    """Fields every scenario may use, with a closed root so misspellings fail validation."""

    name: str
    description: str
    component_type: ComponentType
    product_family: str
    scenario_type: str | None = None
    environments: Environments
    auth: Auth = Field(default_factory=Auth)
    repos: dict[str, str] = Field(default_factory=dict)
    schema_urls: dict[str, str] = Field(default_factory=dict)
    integration: Integration | None = None
    depends_on: list[Dependency] = Field(default_factory=list)
    # Scenarios with a static floor require this; dynamic scenarios may leave it empty.
    required_checks: list[RequiredCheck] = Field(default_factory=list)
    history: History = Field(default_factory=History)
    checks: Checks = Field(default_factory=Checks)
    tracker: TargetTracker | None = None
    explore: list[ExploreCheck] = Field(default_factory=list)
    #: Hosts outside this engagement, whatever any run of it finds; a host the run is armed with, and the
    #: production address a finding is re-tested at, outrank any entry (`AgentEngagementBoundary`).
    exclude: list[Annotated[str, AfterValidator(_valid_exclusion)]] = Field(default_factory=list)
    notes: str = ""

    #: What `scaffold` writes for a new spec of this shape: fields the tier block starts with, and the
    #: authored check fields.
    SKELETON_TIER: ClassVar[dict] = {}
    SKELETON_CHECKS: ClassVar[dict] = {"required_checks": [], "explore": []}

    @classmethod
    def tier_model(cls):
        """The model one of this shape's tiers is."""
        return cls.model_fields["environments"].annotation.tier_model()

    @classmethod
    def placement_problems(cls, payload, check_names_host) -> list[str]:
        """Checks declared where they cannot bind; none for a shape that binds each check to the hosts its
        scenario selects when the plan is built."""
        del payload, check_names_host
        return []

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        return _identifier(value, label="name")

    @field_validator("product_family")
    @classmethod
    def _valid_product_family(cls, value: str) -> str:
        return _identifier(value, label="product_family")

    @model_validator(mode="after")
    def _shared_privileges_name_their_primary(self):
        """A tier holding several accounts of one privilege marks exactly one primary, so which principal
        `account_low` / `account_high` binds is declared rather than decided by list order."""
        for tier in self.environments.tiers():
            usable = [account for account in self.auth.accounts if (account.tier or "") in ("", tier)]
            for privilege in AccountPrivilege:
                sharing = [account for account in usable if account.privilege == privilege]
                primaries = [account.ref for account in sharing if account.primary]
                if len(sharing) > 1 and len(primaries) != 1:
                    raise ValueError(
                        f"tier {tier!r} holds {len(sharing)} `privilege: {privilege}` accounts "
                        f"({', '.join(account.ref for account in sharing)}); mark exactly one `primary: true`"
                    )
        return self

    def authored_rows(self) -> list:
        """Every check row the spec's author declared, wherever this shape lets them be declared."""
        return [*self.required_checks, *self.explore]

    @model_validator(mode="after")
    def _check_ids_are_unique(self):
        """A plan row id names one row: the rotation and the verdict history are keyed on it."""
        _unique([row.id for row in self.authored_rows()], label="check ids across required_checks and explore")
        return self


#: The spec field that declares each plan section a spec author writes checks for.
SECTION_FIELDS = {PlanSection.FLOOR: "required_checks", PlanSection.EXPLORE: "explore"}
if not set(SECTION_FIELDS.values()) <= set(BaseTargetSpec.model_fields):
    raise RuntimeError("every authored plan section names a field of BaseTargetSpec")


class DeployedProductTargetSpec(BaseTargetSpec):
    """The shape of a spec for one deployed product: its assets, where each lives on every tier, the
    revision to pin to, and how it is built.

    Shared by every scenario that tests a deployed product, rather than owned by one of them, so that a
    second such scenario inherits the fields instead of restating two declarations that must stay identical.
    """

    SKELETON_TIER: ClassVar[dict] = {"addresses": {"app": "https://REPLACE-ME.example"}}
    SKELETON_CHECKS: ClassVar[dict] = {"assets": [{"id": "app", "required_checks": [], "explore": []}]}

    @classmethod
    def placement_problems(cls, payload, check_names_host) -> list[str]:
        """Every check sits where its own `arguments:` say it can bind.

        A check bound to a host (`target_url` / `target_host`) is owed to the asset whose address it tests; at
        target level it would be handed no host. A check that names none reads an artifact, so on an asset
        it would be tied to an address it never uses. One legal place per check keeps the floor unambiguous.
        A spec this model refuses is reported by that refusal, so nothing is placed for it here.
        """
        try:
            spec = cls.model_validate(payload)
        except ValidationError:
            return []
        placed = [(section, row, None) for section in SECTION_FIELDS.values() for row in getattr(spec, section)]
        placed += [(section, row, asset.id) for asset in spec.assets
                   for section in SECTION_FIELDS.values() for row in getattr(asset, section)]
        problems = []
        for section, row, asset in placed:
            if not row.skill:
                continue
            where = section if asset is None else f"assets[{asset!r}].{section}"
            try:
                bound_to_host = check_names_host(row.skill)
            except CheckUnreadable as error:
                problems.append(f"{where}: '{row.id}' -> check '{row.skill}' cannot be placed: {error}")
                continue
            if bound_to_host is None:
                continue  # No such check; the reference rule reports it, and it has no place to be wrong about.
            if asset is None and bound_to_host:
                problems.append(f"{where}: '{row.id}' -> check '{row.skill}' is bound to a host, so it is declared "
                                "on the asset it tests")
            elif asset is not None and not bound_to_host:
                problems.append(f"{where}: '{row.id}' -> check '{row.skill}' takes no host, so it is declared at "
                                "target level")
        return problems

    environments: DeployedEnvironments
    #: The product's components. Every check that needs a host is declared on one of them; the
    #: target-level `required_checks` / `explore` hold only checks that name no host.
    assets: list[Asset] = Field(default_factory=list)
    #: One entry per repository whose deployed commit this target reads, primary first.
    source_pin: list[SourcePin] = Field(default_factory=list)
    build: Build = Field(default_factory=Build)

    def authored_rows(self) -> list:
        return [*super().authored_rows(), *(row for asset in self.assets for row in (*asset.required_checks,
                                                                                   *asset.explore))]

    @model_validator(mode="after")
    def _every_asset_is_declared_once_and_addressed(self):
        """An address names a declared asset, and a declared asset has an address on some tier."""
        known = set(_unique([asset.id for asset in self.assets], label="asset ids"))
        addressed = set()
        for tier, block in self.environments.tiers().items():
            unknown = sorted(set(block.addresses) - known)
            if unknown:
                raise ValueError(f"environments.{tier}.addresses names undeclared asset(s): {', '.join(unknown)}")
            addressed.update(block.addresses)
        unaddressed = sorted(known - addressed)
        if unaddressed:
            raise ValueError(f"asset(s) with no address on any tier: {', '.join(unaddressed)}")
        return self

    @model_validator(mode="after")
    def _no_address_range_holds_an_exclusion(self):
        """An address range overlapping an exclusion is refused: armed, the whole range outranks the
        exclusion and every address in it is scanned. Onboarding declares the ranges around it instead."""
        for tier, block in self.environments.tiers().items():
            for asset, address in block.addresses.items():
                if not host_scope_mod.is_address_range(address):
                    continue
                if entry := host_scope_mod.excluded(address, self.exclude):
                    raise ValueError(
                        f"environments.{tier}.addresses.{asset} {address!r} holds addresses the target excludes "
                        f"({entry!r}); declare the ranges around them instead")
        return self

    @model_validator(mode="after")
    def _a_floor_is_declared(self):
        if not self.required_checks and not any(asset.required_checks for asset in self.assets):
            raise ValueError("a deployed product owes a floor: declare required_checks on an asset")
        return self

    @model_validator(mode="after")
    def _host_references_name_their_asset(self):
        """A `{host}` login URL and a version endpoint each name the asset whose address they resolve on."""
        known = {asset.id for asset in self.assets}
        for method in self.auth.methods:
            if method.names_host() or method.asset:
                _require_asset(method.asset, known, label=f"auth.methods[{method.id!r}].asset")
        for entry in self.source_pin:
            if entry.resolution_method() is SourcePinMethod.VERSION_ENDPOINT:
                _require_asset(entry.asset, known, label=f"source_pin[{entry.repo!r}].asset")
        return self


def _require_asset(asset, known, *, label):
    if not asset:
        raise ValueError(f"{label} must name the asset whose address it resolves against")
    if asset not in known:
        raise ValueError(f"{label} names undeclared asset {asset!r}")
