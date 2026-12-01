"""Typed in-memory view of a validated target specification."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import pydantic

from dastlib.domain.resolved_target_models import TargetCapabilities
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import spec_models
from dastlib.registry.target_bundles import BundleReference
from dastlib.source_archives import SourceArchive


class SpecDeclarationInvalid(ValueError):
    """A declared block of a target spec that its own model refuses, with its ordered problems.

    Distinct from a block the target does not declare: reading a refused block as absent records no
    pin, or no inventory, for a spec that states one, and every phase still reports success. Raised
    for every such block, so one `except` covers them — `target_catalog` turns it into
    `TargetCapabilityError`.
    """

    def __init__(self, problems):
        super().__init__("; ".join(problems))
        self.problems = list(problems)


def _declared_block(block, model, label):
    """One declared spec block as `model`, carrying the model's own problems under `label`.

    The one route for the blocks that have a model — `source_pin`, `integration`, `autonomous` — so
    what each may say is stated by that model alone and one refusal shape serves every reader.
    """
    if not isinstance(block, dict):
        raise SpecDeclarationInvalid(
            [f"{label}: (root): expected a mapping, got {type(block).__name__}"]
        )
    try:
        return model.model_validate(block)
    except pydantic.ValidationError as invalid:
        raise SpecDeclarationInvalid(spec_models.model_problems(invalid, label)) from invalid


def _declared_rows(rows, model, label):
    """Each row of one declared spec list as `model`; a row its model refuses refuses the list, by name.

    The rows a list-shaped block holds, typed once here, so no reader takes a row's fields by key and a
    misspelled one is refused rather than read as absent.
    """
    if not isinstance(rows, list):
        raise SpecDeclarationInvalid([f"{label}: (root): expected a list of entries, got {type(rows).__name__}"])
    return tuple(_declared_block(row, model, f"{label}[{index}]") for index, row in enumerate(rows))


_ENVIRONMENT_METADATA_KEYS = frozenset(("default_tier", "aws_discovery", "host_path"))


@dataclass(frozen=True)
class ResolvedEnvironment:
    tier: str
    block: dict = field(default_factory=dict)
    host: str = ""
    rules: str = ""


@dataclass(frozen=True)
class TargetSpec:
    name: str
    description: str
    component_type: str
    product_family: str
    environments: dict = field(default_factory=dict)
    integration: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)
    sources: list[dict] = field(default_factory=list)
    repos: dict = field(default_factory=dict)
    schema_urls: dict = field(default_factory=dict)
    source_pin: list = field(default_factory=list)
    depends_on: list[dict] = field(default_factory=list)
    #: The declared rows as written, so `to_dict` returns the spec unchanged; their fields are read through
    #: `required_check_rows`, `explore_rows` and `auth_accounts`, never by key.
    required_checks: list[dict] = field(default_factory=list)
    explore: list[dict] = field(default_factory=list)
    network_checks: list[dict] = field(default_factory=list)
    network_scope: dict = field(default_factory=dict)
    regression: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    tracker: dict = field(default_factory=dict)
    history: dict = field(default_factory=dict)
    notes: str = ""
    raw: dict = field(default_factory=dict, repr=False)
    directory: str = field(default="", repr=False, compare=False)
    bundle: BundleReference | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_mapping(cls, payload):
        if not isinstance(payload, dict):
            return None
        return cls(
            name=str(payload.get("name", "") or ""),
            description=str(payload.get("description", "") or ""),
            component_type=str(payload.get("component_type", "") or ""),
            product_family=str(payload.get("product_family", "") or ""),
            environments=deepcopy(payload.get("environments") or {}),
            integration=deepcopy(payload.get("integration") or {}),
            auth=deepcopy(payload.get("auth") or {}),
            sources=deepcopy(payload.get("sources") or []),
            repos=deepcopy(payload.get("repos") or {}),
            schema_urls=deepcopy(payload.get("schema_urls") or {}),
            source_pin=deepcopy(payload.get("source_pin") or []),
            depends_on=deepcopy(payload.get("depends_on") or []),
            required_checks=deepcopy(payload.get("required_checks") or []),
            explore=deepcopy(payload.get("explore") or []),
            network_checks=deepcopy(payload.get("network_checks") or []),
            network_scope=deepcopy(payload.get("network_scope") or {}),
            regression=deepcopy(payload.get("regression") or {}),
            checks=deepcopy(payload.get("checks") or {}),
            tracker=deepcopy(payload.get("tracker") or {}),
            history=deepcopy(payload.get("history") or {}),
            notes=str(payload.get("notes", "") or ""),
            raw=deepcopy(payload),
        )

    def to_dict(self):
        if self.raw:
            return deepcopy(self.raw)
        return {
            "name": self.name,
            "description": self.description,
            "component_type": self.component_type,
            "product_family": self.product_family,
            "environments": deepcopy(self.environments),
            "integration": deepcopy(self.integration),
            "auth": deepcopy(self.auth),
            "sources": deepcopy(self.sources),
            "repos": deepcopy(self.repos),
            "schema_urls": deepcopy(self.schema_urls),
            "source_pin": deepcopy(self.source_pin),
            "depends_on": deepcopy(self.depends_on),
            "required_checks": deepcopy(self.required_checks),
            "explore": deepcopy(self.explore),
            "network_checks": deepcopy(self.network_checks),
            "regression": deepcopy(self.regression),
            "checks": deepcopy(self.checks),
            "tracker": deepcopy(self.tracker),
            "history": deepcopy(self.history),
            "notes": self.notes,
        }

    def resolve_environment(self, stand, tier_override="", host_override="", rules_override=""):
        environments = self.environments or {}
        tier = tier_override or environments.get("default_tier", "test")
        block = environments.get(tier, {}) if isinstance(environments.get(tier), dict) else {}
        host = host_override or (block.get("host_template", "").replace("{stand}", stand) or block.get("host", ""))
        host_path = environments.get("host_path", "") if isinstance(environments, dict) else ""
        if host and host_path:
            normalized_path = host_path if str(host_path).startswith("/") else "/" + str(host_path)
            existing_path = urlsplit(host).path.rstrip("/")
            if not existing_path.endswith(normalized_path.rstrip("/")):
                host = host.rstrip("/") + normalized_path
        return ResolvedEnvironment(
            tier=str(tier or ""),
            block=deepcopy(block),
            host=str(host or ""),
            rules=str(rules_override or block.get("rules", "") or ""),
        )

    def controlled_write_tiers(self):
        """Tier names that the target itself declares as production-capable."""
        return tuple(
            name
            for name, block in (self.environments or {}).items()
            if name not in _ENVIRONMENT_METADATA_KEYS
            and isinstance(block, dict)
            and block.get("rules") == EnvRules.CONTROLLED_WRITE
        )

    def sanitized_auth_methods(self):
        methods = []
        for method in self.auth.get("methods") or []:
            if not isinstance(method, dict):
                continue
            methods.append(
                {
                    key: value
                    for key, value in method.items()
                    if key in ("id", "type", "note", "token_url", "authorize_url", "client_id")
                    and value not in (None, "")
                }
            )
        return methods

    def auth_accounts(self) -> tuple[spec_models.AuthAccount, ...]:
        """Every declared `auth.accounts` row, typed; a row its model refuses raises `SpecDeclarationInvalid`."""
        return _declared_rows(self.auth.get("accounts") or [], spec_models.AuthAccount, "auth.accounts")

    def required_check_rows(self) -> tuple[spec_models.RequiredCheck, ...]:
        """Every declared `required_checks` row, typed, refused by name as `auth_accounts` is."""
        return _declared_rows(self.required_checks, spec_models.RequiredCheck, "required_checks")

    def explore_rows(self) -> tuple[spec_models.ExploreCheck, ...]:
        """Every declared `explore` row, typed, refused by name as `auth_accounts` is."""
        return _declared_rows(self.explore, spec_models.ExploreCheck, "explore")

    def accounts_for_tier(self, tier):
        """The declared account rows a run of `tier` uses: those naming that tier, and those naming none."""
        wanted = str(tier or "")
        return [account for account in self.auth_accounts() if account.ref and (account.tier or "") in ("", wanted)]

    def account_key(self, account, *, stand="", tier=""):
        """Resolve an explicit external-store reference, or the legacy scoped account name."""
        if account.credential_ref:
            return account.credential_ref
        ref = account.ref
        if account.scope == spec_models.AccountScope.TARGET:
            return ref
        environment = str(stand or "")
        if not environment and str(tier or "") and self.scannable_stand_ids(tier) == [str(tier)]:
            # A fixed-host tier is its own environment; an unresolved multi-stand tier is not.
            environment = str(tier)
        if not (ref and environment):
            return ""
        return f"{ref}@{environment}"

    def account_privileges(self, *, stand="", tier=""):
        """Map environment-qualified credential keys to explicitly declared privileges."""
        return {
            key: str(account.privilege)
            for account in self.accounts_for_tier(tier)
            if account.privilege and (key := self.account_key(account, stand=stand, tier=tier))
        }

    def account_keys(self, *, stand="", tier=""):
        """Return resolvable credential keys in declaration order; unresolved environments yield none."""
        return [
            key
            for account in self.accounts_for_tier(tier)
            if (key := self.account_key(account, stand=stand, tier=tier))
        ]

    def operator_supplied_account_keys(self, *, stand="", tier=""):
        """Return keys explicitly marked as operator-supplied for this environment."""
        return {
            key
            for account in self.accounts_for_tier(tier)
            if account.provisioning == spec_models.AccountProvisioning.OPERATOR_SUPPLIED
            and (key := self.account_key(account, stand=stand, tier=tier))
        }

    def required_account_keys(self, *, stand="", tier=""):
        """Accounts the approved target requires before authenticated work can proceed."""
        return {
            key for account in self.accounts_for_tier(tier)
            if account.required and (key := self.account_key(account, stand=stand, tier=tier))
        }

    def sanitized_dependencies(self):
        rows = []
        for dependency in self.depends_on or []:
            if isinstance(dependency, dict):
                rows.append({key: value for key, value in dependency.items() if value not in (None, "")})
        return rows

    def required_check_ids(self):
        return [row.id for row in self.required_check_rows() if row.id]

    def explore_skills(self):
        return [row.skill for row in self.explore_rows() if row.skill]

    def network_check_skills(self):
        return [row.get("skill") for row in self.network_checks if isinstance(row, dict) and row.get("skill")]

    def scannable_stand_ids(self, tier):
        """Return declared stands, a singleton fixed-host tier, or no scannable environment."""
        environments = self.environments or {}
        block = environments.get(tier) if isinstance(environments.get(tier), dict) else {}
        block = block or {}
        declared = block.get("stands")
        if isinstance(declared, list) and declared:
            return [str(value) for value in declared if isinstance(value, str) and value]
        template = str(block.get("host_template") or "")
        if block.get("host") or (template and "{stand}" not in template):
            return [str(tier)]
        return []

    def regression_setting(self, key, default):
        """Return a regression setting or the caller's default."""
        return self._spec_setting(self.regression, key, default)

    def network_scope_setting(self, key, default):
        """Return a network-scope setting or the caller's default."""
        return self._spec_setting(self.network_scope, key, default)

    def checks_setting(self, key, default):
        """Return a check-budget setting or the caller's default."""
        return self._spec_setting(self.checks, key, default)

    @staticmethod
    def _spec_setting(block, key, default):
        """Read one setting; absent, empty, or unparseable values use the default."""
        block = block if isinstance(block, dict) else {}
        value = block.get(key)
        if value in (None, ""):
            return default
        if isinstance(default, int) and not isinstance(value, bool):
            try:
                return int(value)
            except (TypeError, ValueError):
                return default
        return value

    def _integration_or_none(self):
        """The declared `integration` block as a model, or None where it is absent OR refused.

        The tolerant half of `integration_block`, for the read-only callers that scan specs loaded
        without validation: a block its own model refuses states nothing they can trust, and raising
        would cost such a caller every other target.
        """
        try:
            return self.integration_block()
        except SpecDeclarationInvalid:
            return None

    def allows_integration_scenario(self, scenario_name):
        """Return whether a target permits its scenario through the gateway."""
        block = self._integration_or_none()
        return bool(block and block.enabled and scenario_name in (block.scenarios or ()))

    def source_archives(self) -> dict[str, SourceArchive]:
        """Uploaded source inputs; descriptive build artifacts have no archive identity."""
        return {
            source.artifact: source.archive
            for row in self.sources
            if row.get("archive") is not None
            if (source := spec_models.SourceEntry.model_validate(row)).archive is not None
        }

    def source_repository_names(self):
        """The repositories this target's `sources[]` name, in declaration order.

        What a check reading source can bind: `layout.target_source_checkouts` is keyed by exactly this
        set, so a row naming anything outside it binds no checkout. Narrower than
        `recorded_repository_names`, which also counts the pinned repository — a run records that one's
        revision without `sources[]` giving a check anywhere to read it.
        """
        names = []
        for source_row in self.sources or ():
            repository = str(source_row.get("repo") or "") if isinstance(source_row, dict) else ""
            if repository and repository not in names:
                names.append(repository)
        return tuple(names)

    def source_pin_entries(self):
        """The declared pin entries as `SourcePin` models, primary first.

        An absent pin is an absent `source_pin` key, which is an empty tuple. A row the model refuses
        is a declared pin that cannot be read — a different fact from a target declaring none — so it
        raises here rather than silently reading as absent. `SourcePin` is the one grammar for what a
        row may say, so this accessor and `dast targets validate` refuse the same rows.
        """
        if self.source_pin and not isinstance(self.source_pin, list):
            raise SpecDeclarationInvalid(
                [f"source_pin: (root): expected a list of entries, got {type(self.source_pin).__name__}"]
            )
        entries = []
        for index, row in enumerate(self.source_pin or ()):
            label = f"source_pin[{row.get('repo') or index}]" if isinstance(row, dict) else f"source_pin[{index}]"
            entries.append(_declared_block(row, spec_models.SourcePin, label))
        return tuple(entries)

    def primary_source_pin(self):
        """The entry a caller means when it names no repository, or None."""
        entries = self.source_pin_entries()
        return entries[0] if entries else None

    def integration_block(self):
        """The declared `integration` block as a model, or None where the target declares none.

        The strict half: a refused block raises, because read raw it answers truthily for a value
        its own model refuses, which is the misconfiguration becoming a healthy spec. A read-only
        caller that must answer rather than raise asks `_integration_or_none`.
        """
        if not self.integration:
            return None
        return _declared_block(self.integration, spec_models.Integration, "integration")

    def autonomous_block(self):
        """The declared `integration.autonomous` block as a model, or None.

        Validated as itself rather than through its parent, so a reader asking what this block says
        is refused for this block alone and not for a sibling it never reads.
        """
        autonomous = (self.integration or {}).get("autonomous")
        if autonomous is None:
            return None
        return _declared_block(autonomous, spec_models.Autonomous, "integration/autonomous")

    def autonomous_inventory(self):
        """The declared autonomous stand inventory, or None. Its readers ask for a tier, a resolver,
        a commit repository and stand rows."""
        autonomous = self.autonomous_block()
        return autonomous.inventory if autonomous is not None else None

    def autonomous_eligibility(self):
        """The declared stand-eligibility policy, or None. The model is what refuses an empty
        `required_labels`, which read raw admits every candidate."""
        autonomous = self.autonomous_block()
        return autonomous.eligibility if autonomous is not None else None

    def primary_source_pin_payload(self):
        """The primary entry as plain data, for the stored models that re-validate the declared pin.

        Only the fields the spec SET, not those that merely differ from a default: a stored artifact
        records what a target states, an undeclared field written out as an explicit null is a value
        the next reader has to interpret, and a declared field that happens to equal its default is
        still something the target said.
        """
        primary = self.primary_source_pin()
        return primary.model_dump(mode="json", exclude_unset=True) if primary is not None else {}

    def source_pin_for(self, repository):
        """The entry naming `repository`, or None."""
        return next(
            (entry for entry in self.source_pin_entries() if entry.repo == str(repository)), None
        )

    def pinned_repository_names(self):
        """Every repository the target declares a pin entry for, in declaration order."""
        return tuple(entry.repo for entry in self.source_pin_entries() if entry.repo)

    def deployed_pin_repository_names(self):
        """Every repository whose pin resolves to a commit to check out, in declaration order.

        The subset of the pinned repositories Phase 1 puts on a revision — a version endpoint asks
        the stand, a branch tip asks the mirror. An entry pinning from a committed file names a
        commit held in a file, which the snapshot reads, so it belongs to this target's recorded
        revisions and not to the checkout.
        """
        return tuple(
            entry.repo
            for entry in self.source_pin_entries()
            if entry.repo
            and entry.resolution_method() is not spec_models.SourcePinMethod.COMMITTED_FILE
        )

    def recorded_repository_names(self):
        """Every repository a run against this target records a revision for, in declaration order.

        The snapshot's `source-heads.json` keys, which become the export's `source_commits` — so this
        is also the set the integration must declare a repository key for, the consuming platform
        refusing a report that names a key its binding does not carry.
        """
        names = list(self.source_repository_names())
        for pinned in self.pinned_repository_names():
            if pinned not in names:
                names.append(pinned)
        return tuple(names)

    def integration_repository_keys(self):
        """The repositories this target is triggered by and published under, primary first.

        Read through the model, which refuses a duplicate rather than collapsing it, so what the
        export publishes a section for and what `dast targets validate` admits are one list. A block
        the model refuses states no trustworthy keys, so it states none.
        """
        block = self._integration_or_none()
        return tuple(block.repository_keys or ()) if block else ()

    def capabilities(self, tier_name="", *, scenario_type=""):
        """Resolve optional capabilities, using an explicit scenario override when supplied."""
        environments = self.environments or {}
        tier_block = environments.get(tier_name) if tier_name else {}
        if not isinstance(tier_block, dict):
            tier_block = {}
        build = self.raw.get("build") if isinstance(self.raw, dict) else {}
        if not isinstance(build, dict):
            build = {}
        has_prod_tier = bool(self.controlled_write_tiers())
        has_source = bool(self.sources)
        declared = str((self.raw.get("scenario_type") if isinstance(self.raw, dict) else "") or "").strip()
        return TargetCapabilities(
            scenario_type=str(scenario_type or "").strip() or declared,
            has_source=has_source,
            # Whether the spec DECLARES a pin, read without validating the entries: this summary is
            # asked for on read-only paths that load a spec without validating it, and a refusal
            # raised here would take an audit of a stale spec down instead of describing it.
            has_source_pin=bool(self.source_pin),
            has_build=bool(build.get("from_source")),
            has_aws=bool(tier_block.get("aws_profile")),
            has_prod_tier=has_prod_tier,
        )
