"""Typed in-memory view of a validated target specification."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field

import pydantic

from dastlib.domain import host_scope as host_scope_mod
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


_ENVIRONMENT_METADATA_KEYS = frozenset(("default_tier", "aws_discovery"))


def declared_tiers(environments):
    """The tiers of an `environments` section, in declaration order; its other keys describe no stand."""
    return {name: block for name, block in (environments or {}).items()
            if name not in _ENVIRONMENT_METADATA_KEYS and isinstance(block, dict)}


@dataclass(frozen=True)
class ResolvedEnvironment:
    """One tier as a run resolves it: where each of its assets lives, and the tier's rules.

    `addresses` holds the assets this run is about, keyed by asset id, with `{stand}` resolved. A host the
    operator named that is no declared asset's address is one of `extra_hosts`: inside the run's boundary,
    but owed no asset's floor.
    """

    tier: str
    block: dict = field(default_factory=dict)
    addresses: dict = field(default_factory=dict)
    rules: str = ""
    extra_hosts: tuple = ()

    @property
    def host(self):
        """The run's one host when it has exactly one, asset address or operator-named; `""` otherwise."""
        hosts = (*self.addresses.values(), *self.extra_hosts)
        return hosts[0] if len(hosts) == 1 else ""

    def address(self, asset):
        """This tier's address of `asset`, or `""` where the asset is not part of the resolved run."""
        return str(self.addresses.get(asset) or "")


class ExcludedHostNamed(ValueError):
    """A run was asked to test a host its target's `exclude` keeps out."""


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
    #: `required_check_rows`, `explore_rows`, `asset_rows`, `auth_method_rows` and `auth_accounts`, never by key.
    required_checks: list[dict] = field(default_factory=list)
    explore: list[dict] = field(default_factory=list)
    assets: list[dict] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    network_checks: list[dict] = field(default_factory=list)
    network_scope: dict = field(default_factory=dict)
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
            assets=deepcopy(payload.get("assets") or []),
            exclude=deepcopy(payload.get("exclude") or []),
            network_checks=deepcopy(payload.get("network_checks") or []),
            network_scope=deepcopy(payload.get("network_scope") or {}),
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
            "assets": deepcopy(self.assets),
            "exclude": deepcopy(self.exclude),
            "network_checks": deepcopy(self.network_checks),
            "checks": deepcopy(self.checks),
            "tracker": deepcopy(self.tracker),
            "history": deepcopy(self.history),
            "notes": self.notes,
        }

    def tier_addresses(self, tier, stand=""):
        """Every asset's address on `tier`, `{stand}` resolved; an unresolved stand leaves it templated."""
        block = self._tier_block(tier)
        declared = block.get("addresses") if isinstance(block.get("addresses"), dict) else {}
        return {
            str(asset): str(address).replace(spec_models.STAND_PLACEHOLDER, stand) if stand else str(address)
            for asset, address in declared.items()
        }

    def resolve_environment(self, stand, tier_override="", scope_hosts=(), rules_override=""):
        """Resolve one tier for a run, confined to `scope_hosts` when the operator named hosts.

        Confined by `host_scope.narrowed`: a named host keeps the assets it designates, a single named host on
        a tier of one asset is that asset at another address — the stand an operator chose — and any other
        named host is one of the run's `extra_hosts`, which no asset's floor is owed on.
        """
        tier = str(tier_override or self.default_tier())
        block = self._tier_block(tier)
        addresses = self.tier_addresses(tier, stand)
        self.refuse_excluded_names(scope_hosts, addresses)
        addresses, extra_hosts = host_scope_mod.narrowed(addresses, scope_hosts)
        return ResolvedEnvironment(
            tier=tier,
            block=deepcopy(block),
            addresses=addresses,
            rules=str(rules_override or block.get("rules", "") or ""),
            extra_hosts=extra_hosts,
        )

    def refuse_excluded_names(self, named, addresses):
        """Refuse a named host the target excludes that none of `addresses` serves.

        Naming a host arms it — beside the assets, or as the one asset at another place — and an armed host
        outranks the target's exclusions, so a name would otherwise widen the engagement past them.
        """
        refused = [
            f"{host} (excluded by {entry!r})"
            for host in named or () if str(host).strip() and not host_scope_mod.served_by(host, addresses)
            if (entry := host_scope_mod.excluded(host, self.exclude))
        ]
        if refused:
            raise ExcludedHostNamed(f"the target excludes {', '.join(refused)}; a run cannot be armed with it")

    def default_tier(self):
        """The tier a run tests when none is named: the spec's `default_tier`, else `test`."""
        return str((self.environments or {}).get("default_tier") or "test")

    def _tier_block(self, tier):
        return declared_tiers(self.environments).get(tier, {})

    def tier_names(self):
        """Every declared environment tier, in declaration order."""
        return tuple(declared_tiers(self.environments))

    def declared_addresses(self):
        """Every concrete `(asset id, address)` on any tier and declared stand, in declaration order."""
        return tuple(dict.fromkeys(
            pair for place in self.places() for pair in self.tier_addresses(*place).items() if pair[1]
        ))

    @staticmethod
    def place_label(tier, stand):
        """A `(tier, stand)` as a person reads it; a tier that is its own stand is said once, a blank half left out."""
        return " · ".join(dict.fromkeys(filter(None, (tier, stand))))

    def environment_choices(self):
        """Every `(tier, stand)` a requester can name; the stand is blank where `scannable_stand_ids` has none."""
        return tuple((tier, stand) for tier in self.tier_names() for stand in self.scannable_stand_ids(tier) or ("",))

    def places(self):
        """Every `(tier, declared stand)`, in declaration order."""
        return tuple((tier, stand) for tier in self.environments or {} for stand in self.scannable_stand_ids(tier))

    def environments_on_host(self, target):
        """The `(tier, stand)` places declared on the host `target` names.

        Those on its own origin when any is; else those on that host at another port or scheme, which is still
        the machine they serve from.
        """
        host = host_scope_mod.canonical_host(target)
        return (self._places_where(lambda address: host_scope_mod.same_origin(target, address))
                or self._places_where(lambda address: host_scope_mod.canonical_host(address) == host))

    def environments_above(self, target):
        """The `(tier, stand)` places declared on a domain `target`'s host is below."""
        host = host_scope_mod.canonical_host(target)
        return self._places_where(
            lambda address: host_scope_mod.is_at_or_below(host, host_scope_mod.canonical_host(address)))

    def _places_where(self, matches):
        return tuple(place for place in self.places() if any(map(matches, self.tier_addresses(*place).values())))

    def asset_of(self, target):
        """The asset whose address, on any tier, owns `target` (`host_scope.owning_key`); `""` for none.

        The one answer to "which component is this", independent of the tier it was reached on, so a
        finding recorded on a stand is the same asset as its production counterpart.
        """
        return host_scope_mod.owning_key(target, self.declared_addresses())

    def asset_rows(self) -> tuple[spec_models.Asset, ...]:
        """Every declared asset, typed, refused by name as `auth_accounts` is."""
        return _declared_rows(self.assets, spec_models.Asset, "assets")

    def controlled_write_tiers(self):
        """Tier names that the target itself declares as production-capable."""
        return tuple(
            name
            for name in self.tier_names()
            if self._tier_block(name).get("rules") == EnvRules.CONTROLLED_WRITE
        )

    def sanitized_auth_methods(self):
        """Each declared auth method's descriptor fields — never a credential — with blanks dropped."""
        descriptor = {"id", "type", "note", "token_url", "authorize_url", "client_id", "asset"}
        return [
            {key: value for key, value in method.model_dump(include=descriptor).items() if value not in (None, "")}
            for method in self.auth_method_rows()
        ]

    def auth_method_rows(self) -> tuple[spec_models.AuthMethod, ...]:
        """Every declared `auth.methods` row, typed, refused by name as `auth_accounts` is."""
        return _declared_rows(self.auth.get("methods") or [], spec_models.AuthMethod, "auth.methods")

    def auth_accounts(self) -> tuple[spec_models.AuthAccount, ...]:
        """Every declared `auth.accounts` row, typed; a row its model refuses raises `SpecDeclarationInvalid`."""
        return _declared_rows(self.auth.get("accounts") or [], spec_models.AuthAccount, "auth.accounts")

    def required_check_rows_at_target(self) -> tuple[spec_models.RequiredCheck, ...]:
        """The target-level `required_checks` rows — the checks that name no host — typed."""
        return _declared_rows(self.required_checks, spec_models.RequiredCheck, "required_checks")

    def explore_rows_at_target(self) -> tuple[spec_models.ExploreCheck, ...]:
        """The target-level `explore` rows — the menu entries that name no host — typed."""
        return _declared_rows(self.explore, spec_models.ExploreCheck, "explore")

    def required_check_rows(self) -> tuple[spec_models.RequiredCheck, ...]:
        """Every declared floor row on any tier: target-level first, then each asset's, typed."""
        return (*self.required_check_rows_at_target(), *(row for asset in self.asset_rows()
                                                        for row in asset.required_checks))

    def explore_rows(self) -> tuple[spec_models.ExploreCheck, ...]:
        """Every declared exploration entry on any tier, in the same order as `required_check_rows`."""
        return (*self.explore_rows_at_target(), *(row for asset in self.asset_rows() for row in asset.explore))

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

    def resolved_accounts(self, *, stand="", tier=""):
        """Each declared-privilege account of this tier as `{key, privilege, role, primary}`, keys only."""
        return [
            {"key": key, "privilege": str(account.privilege), "role": account.role or "", "primary": account.primary}
            for account in self.accounts_for_tier(tier)
            if account.privilege and (key := self.account_key(account, stand=stand, tier=tier))
        ]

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

    def explore_ids(self):
        return [row.id for row in self.explore_rows() if row.id]

    def network_check_skills(self):
        return [row.get("skill") for row in self.network_checks if isinstance(row, dict) and row.get("skill")]

    def scannable_stand_ids(self, tier):
        """The tier's declared stands; the tier itself when its addresses carry no `{stand}`; else none."""
        declared = self._tier_block(tier).get("stands")
        if isinstance(declared, list) and declared:
            return [str(value) for value in declared if isinstance(value, str) and value]
        addresses = self.tier_addresses(tier)
        if addresses and not any(spec_models.STAND_PLACEHOLDER in address for address in addresses.values()):
            return [str(tier)]
        return []

    def consults_tracker(self, org) -> bool:
        """Whether a run of this target has an issue tracker to ask: the organisation connects one, and the target
        enables it and states what to ask."""
        tracker = self.tracker if isinstance(self.tracker, dict) else {}
        return bool(org.get("tracker") and tracker.get("enabled") and tracker.get("queries"))

    def network_scope_setting(self, key, default):
        """Return a network-scope setting or the caller's default."""
        return self._spec_setting(self.network_scope, key, default)

    @property
    def check_settings(self) -> spec_models.Checks:
        """The target's `checks` block, with the model's own defaults for what it leaves out."""
        return _declared_block(self.checks or {}, spec_models.Checks, "checks")

    def dependency_rows(self) -> tuple[spec_models.Dependency, ...]:
        """The target's `depends_on` entries, typed."""
        return _declared_rows(self.depends_on or [], spec_models.Dependency, "depends_on")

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
