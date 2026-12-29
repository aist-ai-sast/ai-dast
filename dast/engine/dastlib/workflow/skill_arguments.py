r"""Bind declared skill arguments and context to runtime invocation lines.

Required arguments without a run value are refused. The wire form supports ``$name``
substitution, double-quoted whitespace/empty values, and escaped positional shell parameters.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from dastlib import org_config
from dastlib.domain import host_scope as host_scope_mod, resolved_target_models
from dastlib.domain.agent_execution_models import AgentEngagementBoundary
from dastlib.domain.runbook_artifact_models import PreparedResource
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import spec_models as spec_models_mod

#: Check-skill invocation namespace and repository root.
COMMAND_NAMESPACE = "checks"
COMMAND_ROOT = (".claude", "commands")

#: Repository wordlists are passed to checks as an absolute directory.
DICTIONARY_ROOT = (".claude", "dictionaries")

#: Scheme used when a plan row holds a bare host.
DEFAULT_SCHEME = "https"

_FENCE = "---"


class SkillArgumentError(RuntimeError):
    """A skill's declared argument cannot be bound, naming the argument and why."""


@dataclasses.dataclass(frozen=True)
class RunValues:
    """Raw run/job values from which ``ARGUMENT_SOURCES`` resolves skill arguments."""

    #: The asset under test as the plan row states it — a bare host and an absolute URL both occur.
    target: str = ""
    #: Where this job may write the files its own techniques produce, inside the run folder.
    work_dir: str = ""
    #: This job's out-of-band channel, as `oob.callback_for` prepared it.
    callback: Mapping = dataclasses.field(default_factory=dict)
    #: Organisation callback-server declaration used by scanners that register their own channel.
    oob: Mapping = dataclasses.field(default_factory=dict)
    #: Organisation-operated infrastructure declaration.
    operator: Mapping = dataclasses.field(default_factory=dict)
    #: The runbook's `values`, keyed by argument name.
    prepared_values: Mapping = dataclasses.field(default_factory=dict)
    #: The run's declared-privilege identities, keys only.
    accounts: tuple[resolved_target_models.ResolvedAccount, ...] = ()
    #: Where the run may send traffic, and the assets this job names.
    boundary: AgentEngagementBoundary = dataclasses.field(default_factory=AgentEngagementBoundary)
    scope: tuple[str, ...] = ()
    #: The resources the run prepared and still uses.
    resources: tuple[PreparedResource, ...] = ()
    #: Whether this run may run sqlmap.
    sqlmap_allowed: bool = False
    #: Repository name -> checkout directory.
    source_checkouts: Mapping = dataclasses.field(default_factory=dict)
    #: The one source repository this job's plan rows name, or "" when they name none.
    repository: str = ""
    #: Project checkout root.
    project_root: str = ""
    #: What the job may do to the asset, as the run granted it.
    env_rules: str = ""
    #: Run/job identities for engine commands addressed to the current work item.
    run_id: str = ""
    job_id: str = ""
    #: Resolved non-secret authentication descriptors.
    auth_methods: tuple[resolved_target_models.ResolvedTargetAuthMethod, ...] = ()


@dataclasses.dataclass(frozen=True)
class ArgumentSource:
    """One argument's meaning, source, reader, and binding policy."""

    means: str
    source: str
    read: Any
    #: Whether an absent value can settle the row while the plan is built.
    decided_at_plan: bool = False
    #: Whether a skill may declare this value optional and continue with a narrower branch.
    may_be_optional: bool = True
    #: A shared methodology may query this non-secret value through ``dast job``.
    job_queryable: bool = False
    #: The value is the asset one job is about, so it is answered only for a job naming one asset.
    names_target: bool = False
    #: The value spans lines, so it is read with ``dast job <name>`` and never bound into the one-line
    #: invocation.
    query_only: bool = False
    #: An empty value is an answer — the run holds none — which ``dast job`` prints, rather than a value the
    #: run failed to supply, which it refuses.
    empty_is_none: bool = False


def _callback_host(values: RunValues) -> str:
    prepared = values.callback if isinstance(values.callback, dict) else {}
    return str(prepared.get("host") or "")


def _oob_field(name: str):
    """Build a reader for one ``org_config``-owned callback-server field."""
    readers = {"interactsh_server": org_config.oob_server, "token_ref": org_config.oob_token_ref}
    if name not in readers:
        raise SkillArgumentError(
            f"the argument map reads `oob.{name}`, which org_config does not expose; it reads "
            f"{', '.join(sorted(readers))}"
        )

    def read(values: RunValues) -> str:
        declared = values.oob if isinstance(values.oob, dict) else {}
        return readers[name]({"oob": declared})

    return read


def _operator_field(name: str):
    """Build a reader for one declared operator-infrastructure field."""
    if name not in org_config.OPERATOR_INFRASTRUCTURE:
        raise SkillArgumentError(
            f"the argument map reads `operator.{name}`, which org_config does not declare; it holds "
            f"{', '.join(org_config.OPERATOR_INFRASTRUCTURE)}"
        )

    def read(values: RunValues) -> str:
        declared = values.operator if isinstance(values.operator, dict) else {}
        return str(declared.get(name) or "")

    return read


def _account_key(privilege: str):
    """Build a reader for the credential key `privilege` binds — its one account, else its primary."""
    wanted = str(privilege)

    def read(values: RunValues) -> str:
        matches = [row for row in values.accounts if row.privilege == wanted and row.key]
        if len(matches) > 1:
            matches = [row for row in matches if row.primary]
        if len(matches) > 1:
            # List order must not select a security principal; the spec validator refuses this shape.
            raise SkillArgumentError(
                f"the target spec marks {len(matches)} `privilege: {wanted}` accounts primary "
                f"({', '.join(sorted(row.key for row in matches))}); mark exactly one"
            )
        return matches[0].key if matches else ""

    return read


def _accounts_table(accounts) -> str:
    """The `accounts` value: one identity per line — key, privilege, role, `primary` — tab-separated."""
    return "\n".join(
        "\t".join((row.key, row.privilege, row.role.replace("\t", " "), "primary" if row.primary else ""))
        for row in accounts
    )


def _scope_hosts(values: RunValues) -> str:
    """Every host this job may contact by exact name: the engagement's own, and the ones the job itself names
    that no exclusion covers."""
    named = [entry for entry in values.scope
             if not entry.startswith("*.") and not values.boundary.exclusion_of(entry)]
    hosts = (host_scope_mod.canonical_host(entry) for entry in (*values.boundary.in_scope, *named))
    return "\n".join(dict.fromkeys(filter(None, hosts)))


def _scope_roots(values: RunValues) -> str:
    """The domain of every `*.domain` entry the job names: hosts below it may be swept."""
    domains = (host_scope_mod.normalize_host(entry) for entry in values.scope if entry.startswith("*."))
    return "\n".join(dict.fromkeys(filter(None, domains)))


def _resources_table(resources) -> str:
    """The `resources` value: one JSON object per line, without its cleanup fields and evidence sequences."""
    return "\n".join(
        json.dumps(row.for_checks().model_dump(mode="json", exclude={"evidence_seqs"}), sort_keys=True)
        for row in resources
    )


def _source_root(values: RunValues) -> str:
    """Return the checkout this job reads: the repository its rows name, or the sole declared one.

    A target naming several repositories is still refused when nothing names which one to read, because
    binding by mapping order would hand a check half the product and an empty grep reads the same as a
    clean tree. What lifts the refusal is the plan row declaring `repository`, which is also what places
    the row's findings in the export section for that repository.
    """
    rows = values.source_checkouts if isinstance(values.source_checkouts, dict) else {}
    declared = sorted(str(repo) for repo in rows if str(repo))
    named = str(values.repository or "")
    if named:
        if named not in declared:
            raise SkillArgumentError(
                f"the plan row names repository {named!r}, which this target's sources do not declare "
                f"({', '.join(declared) or 'none declared'})"
            )
        return str(rows.get(named) or "")
    if len(declared) > 1:
        raise SkillArgumentError(
            f"this target's sources name more than one repository ({', '.join(declared)}), so which "
            f"one a check reads would be decided by mapping order; declare `repository` on the check "
            f"row to bind one of them"
        )
    return str(rows.get(declared[0]) or "") if declared else ""


def _prepared_value(key: str):
    """Build a reader for the value the run's preparation recorded under an argument name."""

    def read(values: RunValues) -> str:
        return str(values.prepared_values.get(key) or "")

    return read


#: The one map. Every name a check skill may declare, what it means to a payload author, and the exact
#: place its value comes from. A skill declaring a name absent from here is refused with that name.
ARGUMENT_SOURCES: dict[str, ArgumentSource] = {
    "target_url": ArgumentSource(
        'the asset as an absolute URL, path included: `"$target_url/api/users"`',
        "the plan row's target",
        lambda values: target_shapes(values.target)[1],
        job_queryable=True,
        names_target=True,
    ),
    "target_host": ArgumentSource(
        "the ASSET's bare name, for a `Host:` header, `openssl s_client -connect`, `dig`, `nmap`. Not "
        "the packet's `target.resolved.target_host`, which is the RUN's target as the spec declares it "
        "— a URL, and one value where a run may hold many assets",
        "the plan row's target",
        lambda values: target_shapes(values.target)[0],
        job_queryable=True,
        names_target=True,
    ),
    "auth_methods": ArgumentSource(
        "how this product authenticates, as the run resolved it — one method per line, tab-separated: "
        "identifier, type, token URL, authorize URL, note. Descriptors only and never a credential, "
        "which travels as a credentials-store key. What a check picks a login shape BY, and what "
        "`session-auth` reads to avoid assuming a scheme: the estate mixes cookie, bearer, PAT and "
        "digest products, and a flow hard-coded for one authenticates as nobody on another. Empty "
        "means the run resolved none, which makes the authenticated half an `inconclusive` lead "
        "naming the account rather than a `safe`",
        "the run's resolved target",
        lambda values: "\n".join(
            "\t".join((method.identifier, method.auth_type, method.token_url, method.authorize_url,
                       method.note.replace("\t", " ")))
            for method in values.auth_methods
        ),
        job_queryable=True,
        query_only=True,
    ),
    "work_dir": ArgumentSource(
        "a directory that exists and this job may write to, for the files a technique produces — a "
        "crafted upload, a candidate list, a tool's output. It is inside the run folder and named by "
        "the job, so what a verdict cites is still there on this host when the finding is written, "
        "which a bare relative path or `/tmp` is not. It is EXCLUDED from the durable backup, so it "
        "holds working material rather than the evidence a report carries — and bulk material pulled "
        "back from the target belongs in neither place",
        "this job's own `artifacts/check-work/<job>` directory",
        lambda values: values.work_dir,
        job_queryable=True,
    ),
    "env_rules": ArgumentSource(
        "what this job may do to the asset: `full`, `controlled-write` or `read-only`, each defined by the "
        "autonomy envelope in `CLAUDE.md`. What a write proof is gated on",
        "the rules this run granted the job",
        # A job granted none may do the least, so a gate that only names the tiers it admits stays closed.
        lambda values: values.env_rules or str(EnvRules.READ_ONLY),
        job_queryable=True,
        may_be_optional=False,
    ),
    "oob_host": ArgumentSource(
        "this job's callback receiver — the interaction is the evidence",
        "this job's out-of-band channel",
        _callback_host,
        decided_at_plan=True,
    ),
    "run_id": ArgumentSource(
        "this run's id, for a `dast` command that must name the run it answers for",
        "the run this job belongs to",
        lambda values: values.run_id,
        may_be_optional=False,
    ),
    "job_id": ArgumentSource(
        "this check job's id, which scopes what the job owns — its callback channel, and the prefix a "
        "staged payload file is served under",
        "the job being dispatched",
        lambda values: values.job_id,
        may_be_optional=False,
    ),
    "serve_host": ArgumentSource(
        "the host that serves a file the target must fetch and parse",
        "this job's out-of-band channel",
        _callback_host,
        decided_at_plan=True,
    ),
    "oob_server": ArgumentSource(
        "the callback SERVER a scanner must register its OWN channel against — `nuclei -iserver`, an "
        "`interactsh-client` a technique drives itself. Distinct from `oob_host`, which is the channel "
        "this job already holds: a scanner that mints its own cannot be handed one. A scanner must use "
        "the configured callback server to avoid silently registering against an unreachable default. "
        "Empty means the organisation declares no server of its own and the "
        "client's default applies — which a check says out loud rather than reading as a negative",
        "`oob.interactsh_server` in dast/config/org.yaml",
        _oob_field("interactsh_server"),
        decided_at_plan=True,
    ),
    "oob_token_ref": ArgumentSource(
        "the credentials-store KEY of the shared token that server requires — `nuclei -itoken` and "
        "every other registering client. The key, never the token: the invocation line is echoed into "
        "the job message and the activity log. Resolve it the way `session-auth.md` resolves an "
        "account key. Against a token-protected server a client without one is refused with "
        "`invalid token provided`, after which its callback payloads go out with the placeholder "
        "unsubstituted — so an absent token is silence that reads as the target being safe. Empty "
        "means the server takes none",
        "`oob.token_ref` in dast/config/org.yaml",
        _oob_field("token_ref"),
        decided_at_plan=True,
    ),
    "listener_host": ArgumentSource(
        "a host the operator runs that accepts a raw TCP or TLS connection — a reverse shell, a JNDI "
        "referral server, an NTLM-coercion listener. The relay cannot stand in: it answers its own "
        "protocols on their own ports and gives no shell",
        "`operator.listener_host` in dast/config/org.yaml",
        _operator_field("listener_host"),
    ),
    "listener_port": ArgumentSource(
        "the port that listener is on — separate because payloads write the two apart as often as "
        "together (`nc host port`, `/dev/tcp/host/port`)",
        "`operator.listener_port` in dast/config/org.yaml",
        _operator_field("listener_port"),
    ),
    "responder_host": ArgumentSource(
        "the host and port of the operator's programmable HTTP responder",
        "`operator.responder_host` in dast/config/org.yaml",
        _operator_field("responder_host"),
    ),
    "idp_host": ArgumentSource(
        "the host and port of an identity provider the operator runs and whose assertions this run "
        "authors — `https://$idp_host/realms/<realm>/protocol/saml/descriptor` is its metadata. A "
        "product that federates identity can only be tested past its login form against one: the "
        "assertion is where the identity, its attributes and its signature are decided, and a public "
        "IdP decides all three for us. Empty means the organisation runs none, which makes the "
        "federated half an `inconclusive` lead naming this value rather than a `safe`",
        "`operator.idp_host` in dast/config/org.yaml",
        _operator_field("idp_host"),
    ),
    "idp_realm": ArgumentSource(
        "the realm on that identity provider this run's assertions come from — separate because the "
        "host is one fact per organisation while the realm is what a fixture creates and a payload "
        "names on its own (`/realms/$idp_realm/protocol/saml`)",
        "`operator.idp_realm` in dast/config/org.yaml",
        _operator_field("idp_realm"),
    ),
    "dns_zone": ArgumentSource(
        "a zone delegated to a nameserver the operator runs, which DNS rebinding needs because the "
        "answer has to change between two lookups",
        "`operator.dns_zone` in dast/config/org.yaml",
        _operator_field("dns_zone"),
    ),
    "ns_ip": ArgumentSource(
        "that nameserver's own address, which a rebinding payload names directly",
        "`operator.ns_ip` in dast/config/org.yaml",
        _operator_field("ns_ip"),
    ),
    "account_low": ArgumentSource(
        "the credentials-store key of the least-privileged identity this run holds — the principal a "
        "check uses when asking whether something is reachable that should not be",
        "the target spec account row declaring `privilege: low`",
        _account_key(spec_models_mod.AccountPrivilege.LOW),
        decided_at_plan=True,
    ),
    "accounts": ArgumentSource(
        "every identity this run holds — one per line, tab-separated: credentials-store key, privilege, "
        "role, and `primary` for the one `account_low` / `account_high` bind. Keys, never secrets. What a "
        "check needs when it compares principals of one privilege, such as two tenants for cross-tenant "
        "access; empty means the run holds none",
        "the target spec account rows declaring a `privilege`",
        lambda values: _accounts_table(values.accounts),
        job_queryable=True,
        query_only=True,
        empty_is_none=True,
    ),
    "excluded_hosts": ArgumentSource(
        "the hosts this engagement keeps out, one per line — a host, a CIDR, or `*.domain` for every host "
        "below that domain, each in its canonical spelling. What a check's scope helpers bind its exclusions "
        "from; empty means the target excludes nothing",
        "the target spec's `exclude`, as the run was launched with it",
        # In the one spelling every reader compares (`host_scope.canonical_exclusion`), so a URL or a port in
        # the spec's entry cannot make a check's own comparison miss it.
        lambda values: "\n".join(dict.fromkeys(
            filter(None, (host_scope_mod.canonical_exclusion(entry) for entry in values.boundary.excluded)))),
        job_queryable=True,
        query_only=True,
        empty_is_none=True,
    ),
    "scope_hosts": ArgumentSource(
        "the hosts this job may contact by exact name, one per line. An exclusion does not apply to one: the "
        "engagement listed it. Empty means none beyond the job's own `target_host`",
        "the run's engagement boundary, and the job's own scope less what the engagement excludes",
        _scope_hosts,
        job_queryable=True,
        query_only=True,
        empty_is_none=True,
    ),
    "scope_roots": ArgumentSource(
        "the domains under which this job may contact any host no exclusion names, one per line, each written "
        "without `*.`. A domain only an exact host is listed under is not one. Empty means none",
        "the `*.domain` entries of the job's own scope",
        _scope_roots,
        job_queryable=True,
        query_only=True,
        empty_is_none=True,
    ),
    "resources": ArgumentSource(
        "what this run holds on the target or beside it: accounts, tenants, buckets, objects, files — one JSON "
        "object per line with `resource`, `kind`, `status`, `resource_id`, `detail`, `details` and "
        "`created_this_run`. Only one with `created_this_run: true`, or whose `details` or `detail` state that "
        "this engagement owns it, is ours to change. Empty means the run holds none",
        "the run's record of what it prepared",
        lambda values: _resources_table(values.resources),
        job_queryable=True,
        query_only=True,
        empty_is_none=True,
    ),
    "sqlmap_allowed": ArgumentSource(
        "whether this run may run sqlmap, `yes` or `no`",
        "the operator's presence in an attended run, the registered policy in an unattended one",
        lambda values: "yes" if values.sqlmap_allowed else "no",
        job_queryable=True,
        query_only=True,
    ),
    "account_high": ArgumentSource(
        "the credentials-store key of the most-privileged identity this run holds — the principal that "
        "legitimately owns the objects a lower one must not reach",
        "the target spec account row declaring `privilege: high`",
        _account_key(spec_models_mod.AccountPrivilege.HIGH),
        decided_at_plan=True,
    ),
    "dictionaries_dir": ArgumentSource(
        "the directory holding this repository's fuzzing and credential wordlists, absolute: "
        '`-w "$dictionaries_dir/403_bypass.txt"`. A check names the FILE it wants under this '
        "directory and never the directory's own location",
        "`.claude/dictionaries/` in the project tree",
        lambda values: dictionaries_dir(values.project_root),
        decided_at_plan=True,
        may_be_optional=False,
    ),
    "source_root": ArgumentSource(
        "the directory holding this target's source checkout, which a check greps, scans and traces "
        'dataflow through: `semgrep scan "$source_root"`. The clone is pinned to the revision the '
        "run resolved, so what a check reads is the revision the run's conclusions are about",
        "the clone under `source-target/` for the repository this target's `sources[]` name",
        _source_root,
        decided_at_plan=True,
        may_be_optional=False,
    ),
    "apk_path": ArgumentSource(
        "the Android package under static analysis",
        "the `values.apk_path` entry this run's preparation recorded",
        _prepared_value("apk_path"),
    ),
    "asar_path": ArgumentSource(
        "the Electron archive under static analysis",
        "the `values.asar_path` entry this run's preparation recorded",
        _prepared_value("asar_path"),
    ),
    "firmware_path": ArgumentSource(
        "the device firmware image under static analysis — the file as the vendor ships it, before "
        "any carving, so the check reads the container header and the payload's own encryption "
        "rather than someone's earlier extraction of it",
        "the `values.firmware_path` entry this run's preparation recorded",
        _prepared_value("firmware_path"),
    ),
}


def resolved_accounts(snapshot):
    """A resolved target's declared-privilege identities as `RunValues.accounts` rows — keys, never secrets.

    The one reader of them for plan, packet and `dast job`; `snapshot` is the environment `facts.job_target`
    answers.
    """
    known = isinstance(snapshot, (dict, resolved_target_models.ResolvedTarget))
    resolved = resolved_target_models.ResolvedTarget.model_validate(snapshot if known else {})
    return tuple(account for account in resolved.accounts if account.key)


def resolved_auth_methods(snapshot):
    """A resolved target's typed login descriptors, shared by plan, packet and `dast job`.

    A `{host}` in a method's URLs becomes its asset's host in that target; a method whose asset it does not
    address keeps the placeholder, which says the login is not there.
    """
    resolved = resolved_target_models.ResolvedTarget.model_validate(snapshot)
    return tuple(method.on_tier(resolved.addresses) for method in resolved.auth_methods)


def run_values(
    *,
    target: str,
    callback,
    work_dir="",
    operator=None,
    oob=None,
    prepared_values=None,
    accounts=(),
    boundary=None,
    scope=(),
    resources=(),
    sqlmap_allowed=False,
    source_checkouts=None,
    repository="",
    project_root="",
    env_rules="",
    run_id="",
    job_id="",
    auth_methods=(),
) -> RunValues:
    """The raw material for one check job's arguments, from what the job already carries."""
    return RunValues(
        auth_methods=tuple(auth_methods or ()),
        target=str(target or ""),
        work_dir=str(work_dir or ""),
        env_rules=str(env_rules or ""),
        run_id=str(run_id or ""),
        job_id=str(job_id or ""),
        callback=callback if isinstance(callback, dict) else {},
        oob=oob if isinstance(oob, dict) else {},
        operator=operator if isinstance(operator, dict) else {},
        prepared_values=prepared_values if isinstance(prepared_values, dict) else {},
        accounts=tuple(resolved_target_models.ResolvedAccount.model_validate(row) for row in accounts or ()),
        boundary=boundary or AgentEngagementBoundary(),
        scope=tuple(scope or ()),
        resources=tuple(resources or ()),
        sqlmap_allowed=bool(sqlmap_allowed),
        source_checkouts=(source_checkouts if isinstance(source_checkouts, dict) else {}),
        repository=str(repository or ""),
        project_root=str(project_root or ""),
    )


def dictionaries_dir(project_root: str) -> str:
    """Return the absolute wordlist directory, or blank when the project root/directory is absent."""
    if not str(project_root or "").strip():
        # Never resolve an empty project root against the process working directory.
        return ""
    resolved = os.path.abspath(os.path.join(project_root, *DICTIONARY_ROOT))
    return resolved if os.path.isdir(resolved) else ""


def target_shapes(target: str) -> tuple[str, str]:
    """Return the normalized host and path-preserving absolute URL, or two blanks for non-host input."""
    from dastlib.scenarios import base as scenarios_base

    value = str(target or "").strip()
    if not value:
        return "", ""
    host = scenarios_base.normalised_host(value)
    if not host:
        return "", ""
    if "://" in value:
        return host, value.rstrip("/")
    # A bare IPv6 literal needs brackets to be an authority: without them `https://2001:db8::1` reads
    # `db8::1` as the port and every request fails for a reason that has nothing to do with the target.
    authority = f"[{value.rstrip('/')}]" if host.count(":") > 1 and not value.startswith("[") else value.rstrip("/")
    return host, f"{DEFAULT_SCHEME}://{authority}"


def commands_dir(project_root: str) -> str:
    """Return the shared command root used by composition and packet building."""
    return os.path.join(project_root, *COMMAND_ROOT)


def checks_dir(project_root: str) -> str:
    """Return the directory backing the check invocation namespace."""
    return os.path.join(commands_dir(project_root), COMMAND_NAMESPACE)


#: The ceiling on the check names one response advertises, so an answer cannot grow with the skill
#: directory past the gateway's response-size limit.
MAX_ADVERTISED_CHECKS = 200


#: What a skill file is. Declared beside the namespace and the root it lives under, so the one
#: statement of "a check is a document in the check namespace" is here and nowhere else.
SKILL_SUFFIX = ".md"
REPOSITORY_DOCUMENTS = frozenset({"AGENTS.md", "CLAUDE.md", "README.md"})


def check_catalog(project_root: str) -> tuple[dict[str, str], ...]:
    """Every invocable check, as `{"name", "path"}` with the path relative to the project root.

    The single reading of the check namespace. Three questions are answered from it — which checks
    a packet may invoke, whether one name resolves, and which names an edit may offer — so they
    cannot come to disagree about what is invocable.
    """
    if not project_root:
        return ()
    directory = checks_dir(project_root)
    # A namespace that cannot be read raises, including when it is absent: this engine runs checks,
    # so "there are none" is never the honest answer to a tree it could not look in, and a caller
    # that can carry on without them says so by catching `OSError`.
    entries = sorted(os.listdir(directory))
    return tuple(
        {"name": entry.removesuffix(SKILL_SUFFIX),
         "path": os.path.relpath(os.path.join(directory, entry), project_root)}
        for entry in entries
        if entry.endswith(SKILL_SUFFIX) and entry not in REPOSITORY_DOCUMENTS
        and os.path.isfile(os.path.join(directory, entry))
    )


def skill_path(project_root: str, skill: str) -> str:
    """The file a check skill's name resolves to, refusing a name that is not one path segment."""
    name = str(skill or "").strip()
    if not name or Path(name).name != name:
        raise SkillArgumentError("a check assignment needs one safe exact skill key")
    filename = name if name.endswith(SKILL_SUFFIX) else f"{name}{SKILL_SUFFIX}"
    return os.path.join(checks_dir(project_root), filename)


def check_skill_path(project_root: str, skill: str) -> str:
    """Resolve an invocable check-skill file, or return blank when it is absent.

    Total by contract: it answers whether one name resolves, and a tree this engine cannot look in
    resolves nothing. `validate_new_job` turns the blank into a refusal naming the skill, which is
    recoverable work for the agent that proposed it; raising here would instead abort the whole
    result application. The packet builder, which cannot carry on without the catalog, calls
    `check_catalog` directly and refuses.
    """
    try:
        skill_path(project_root, skill)
    except SkillArgumentError:
        return ""
    wanted = str(skill).strip().removesuffix(SKILL_SUFFIX)
    try:
        catalog = check_catalog(project_root)
    except OSError:
        _logger().warning("checks.namespace.unreadable", directory=checks_dir(project_root))
        return ""
    found = next((row for row in catalog if row["name"] == wanted), None)
    return os.path.join(project_root, found["path"]) if found else ""


def check_skill_names(project_root: str, *, limit: int = MAX_ADVERTISED_CHECKS) -> tuple[str, ...]:
    """The admissible values of a check's `skill`, bounded for one response.

    A longer catalog is advertised truncated and recorded as such: the command path keeps accepting
    every name the catalog holds, so a silent cut would publish a shorter admissible set than the
    one enforced.
    """
    try:
        names = tuple(row["name"] for row in check_catalog(project_root))
    except OSError:
        # A read of the queue is not the place a broken deployment should surface; the packet
        # builder refuses, the gateway's start-up check refuses, and this offers no options.
        _logger().warning("checks.namespace.unreadable", directory=checks_dir(project_root))
        return ()
    if len(names) > limit:
        _logger().warning("checks.enum.truncated", advertised=limit, available=len(names))
    return names[:limit]


def _logger():
    """The run logger, imported where it is used so this module stays import-light."""
    from dastlib import observability

    return observability.get_logger()


def no_such_check_reason(skill: str) -> str:
    """Explain an unresolved check using this module's namespace and directory."""
    return (
        f"no check skill named `{skill}`: a plan row's skill is invoked as "
        f"`/{COMMAND_NAMESPACE}:{skill}`, and `{os.path.join(*COMMAND_ROOT, COMMAND_NAMESPACE)}/` "
        f"holds no such file"
    )


def declared_arguments(skill_text: str) -> tuple[str, ...]:
    """Return declared argument names in runtime binding order."""
    return _names(skill_text, "arguments")


#: The arguments that bind a check to the host it tests; a check declaring neither reads an artifact.
HOST_ARGUMENTS = frozenset(name for name, source in ARGUMENT_SOURCES.items() if source.names_target)


def names_host(skill_text: str) -> bool:
    """Whether a check is bound to the host it tests, which is what places it on a target's asset."""
    return bool(HOST_ARGUMENTS & set(declared_arguments(skill_text)))


def optional_arguments(skill_text: str) -> tuple[str, ...]:
    """Return declared arguments that may be bound to an empty value."""
    return _names(skill_text, "optional_arguments")


def check_description(project_root: str, skill: str) -> str:
    """What a check looks for, in its own words; blank for one this corpus does not hold."""
    try:
        with open(skill_path(project_root, skill), encoding="utf-8") as stream:
            return str(_front_matter(stream.read()).get("description") or "").strip()
    except (OSError, SkillArgumentError):
        return ""


def _names(skill_text: str, field: str) -> tuple[str, ...]:
    """Read a YAML-list or space-separated front-matter field in declaration order."""
    block = _front_matter(skill_text)
    declared = block.get(field)
    if declared is None:
        return ()
    names = declared.split() if isinstance(declared, str) else declared
    if not isinstance(names, list):
        raise SkillArgumentError("a skill's `arguments:` is a YAML list of names or a space-separated string of them")
    resolved = []
    for name in names:
        text = str(name or "").strip()
        if not text or len(text.split()) != 1:
            raise SkillArgumentError(f"a skill declares an argument that is not one name: {name!r}")
        resolved.append(text)
    return tuple(resolved)


def _front_matter(skill_text: str) -> dict:
    """Parse the first delimited YAML front-matter block, or return an empty mapping."""
    lines = str(skill_text or "").splitlines()
    if not lines or lines[0].strip() != _FENCE:
        return {}
    end = next((index for index in range(1, len(lines)) if lines[index].strip() == _FENCE), -1)
    if end < 0:
        raise SkillArgumentError("a skill's front-matter block is opened and never closed")
    try:
        parsed = yaml.safe_load("\n".join(lines[1:end]))
    except yaml.YAMLError as error:
        raise SkillArgumentError(f"a skill's front matter is not readable YAML: {error}") from None
    return parsed if isinstance(parsed, dict) else {}


def invocation(skill: str, skill_text: str, values: RunValues) -> str:
    """Build one positional slash-command line from the skill's declared arguments.

    Missing required values refuse the invocation; optional values keep their position as ``""``.
    """
    name = str(skill or "").strip()
    if not name:
        raise SkillArgumentError("a check job needs one exact skill to invoke")
    declared = declared_arguments(skill_text)
    optional = set(optional_arguments(skill_text))
    undeclared_optional = sorted(optional - set(declared))
    if undeclared_optional:
        raise SkillArgumentError(
            f"skill {name} marks {', '.join(undeclared_optional)} optional without declaring them in "
            f"`arguments:`, so the runtime has no position to bind their values to and the body would "
            f"receive the names spelled as written"
        )
    ungrantable_optional = sorted(
        argument
        for argument in optional
        if argument in ARGUMENT_SOURCES and not ARGUMENT_SOURCES[argument].may_be_optional
    )
    if ungrantable_optional:
        raise SkillArgumentError(
            f"skill {name} marks {', '.join(ungrantable_optional)} optional, but the marker cannot mean "
            f"`degrade this branch` for it: this value is one the run always supplies, or one whose "
            f"absence settles the whole row rather than narrowing the check — so `optional_arguments` is "
            f"not how its absence is expressed. Declare it required, or drop it"
        )
    values_bound = []
    for argument in declared:
        known = ARGUMENT_SOURCES.get(argument)
        if known is None:
            raise SkillArgumentError(
                f"skill {name} declares the argument `{argument}`, for which this engine holds no "
                f"source; the names it can bind are {', '.join(sorted(ARGUMENT_SOURCES))}"
            )
        if known.query_only:
            raise SkillArgumentError(
                f"skill {name} declares `{argument}` in `arguments:`, but that value spans lines and cannot "
                f"be bound into a one-line invocation; read it in the body with `dast job {argument}`"
            )
        value = str(known.read(values) or "")
        if not value and argument not in optional:
            raise SkillArgumentError(
                f"skill {name} declares the argument `{argument}` and this run has no value for it, so "
                f"its payloads would address nothing. It reads {known.source}"
            )
        values_bound.append(value)
    # The runtime tokenizer accepts double-quoted whitespace and explicit empty values.
    # Quotes, backslashes, and line breaks are refused below because this wire form cannot escape them.
    written = [
        f'"{value}"' if any(character.isspace() for character in value) else value or '""' for value in values_bound
    ]
    line = " ".join([f"/{COMMAND_NAMESPACE}:{name}", *written])
    # Built, then taken apart again, and refused when the two do not agree. A blacklist of characters
    # that break the line is never finished — a quote closes an argument, a lone carriage return is a
    # line break to one reader and not another — and every one it misses binds the NEXT argument to
    # part of this value, silently. The round trip decides the question the blacklist only guesses at:
    # does this line read back as exactly the values that went into it.
    try:
        read_back = shlex.split(line)[1:]
    except ValueError:
        # An unbalanced quote does not come back as a mismatched list; it stops the tokenizer. Same
        # verdict, reached one step earlier.
        read_back = None
    if read_back != values_bound or "\n" in line or "\r" in line:
        raise SkillArgumentError(
            f"skill {name}'s values do not survive being written as one command line: "
            f"{values_bound!r} became {line!r}. One of them holds a character that re-binds the "
            f"arguments after it, so the check would address something other than what this run named"
        )
    return line


def unsatisfiable_at_plan(skill_text: str, values: RunValues) -> str:
    """Explain an absent/ambiguous required plan-time value, or return blank when satisfiable."""
    optional = set(optional_arguments(skill_text))
    for argument in declared_arguments(skill_text):
        known = ARGUMENT_SOURCES.get(argument)
        if known is None or not known.decided_at_plan or argument in optional:
            continue
        try:
            value = str(known.read(values) or "")
        except SkillArgumentError as ambiguous:
            # Settle ambiguity before packet building can fail a grouped job.
            return f"this check requires `{argument}`, and {ambiguous}"
        if not value:
            return f"this run supplies no `{argument}`, and this check requires it — it reads {known.source}"
    return ""


def declared_context(skill_text: str) -> tuple[str, ...]:
    """Return target-context fields explicitly requested by a skill."""
    return _names(skill_text, "context")


def invocations(skills, skill_text_of, values: RunValues) -> tuple[str, ...]:
    """Build one invocation per distinct skill, preserving first-seen order."""
    names = [str(name).strip() for name in skills]
    if not names or not all(names):
        # Skipping a blank would let its row ride along in a grouped job with no methodology behind its
        # verdict, which is the one outcome worse than refusing the job.
        raise SkillArgumentError(f"every row of a check job names its skill; got {list(skills)!r}")
    lines = []
    for skill in dict.fromkeys(names):
        try:
            text = skill_text_of(skill)
        except KeyError:
            # The caller keys its texts by the row's raw value while this function strips the name, so
            # a row whose skill carries a stray space looks up a key that is not there. Refused as an
            # argument problem, because a bare KeyError escapes the caller's handler and ends the run.
            raise SkillArgumentError(
                f"a check job names the skill {skill!r}, for which it carries no methodology text; "
                f"the row's skill value and the text it was read under have to be the same string"
            ) from None
        lines.append(invocation(skill, text, values))
    return tuple(lines)
