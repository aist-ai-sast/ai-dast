"""Load and validate organisation configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from dastlib.credentials_store import load_credentials_store
from dastlib.layout import resolve_instance_root

try:
    import yaml
except Exception:  # pragma: no cover - yaml is a hard dep in practice
    yaml = None

#: How a profile's credentials are obtained. A closed set: an open "anything else" branch would take a
#: typo down the non-interactive path and silently drop the operator's login gate. `sso` is interactive;
#: `roles-anywhere` (a certificate) and `access-key` (a long-lived IAM access key, used directly or to
#: assume a role) are both non-interactive, and the gate contract branches on the value.
AWS_PROFILE_SOURCES = ("sso", "roles-anywhere", "access-key")


class OrgConfigUnreadable(ValueError):
    """The organisation file exists, but this process cannot read it as a mapping."""


class AwsProfilesInvalid(Exception):
    """The `aws.profiles` block cannot be read as written."""


@dataclass(frozen=True)
class AwsProfile:
    """One declared AWS profile: its name, how its credentials are obtained, and its own settings."""

    name: str
    source: str
    settings: dict = field(default_factory=dict)


def operation_policy(org):
    """The org's ceiling on one registered experiment, or the engine default when none is declared."""
    from dastlib.domain.operation_models import OperationPolicy

    return OperationPolicy.model_validate((org or {}).get("operation_policy") or {})


def preparation_settings(org):
    """The execution profiles and limits the org declares for prepared operations, or the engine defaults."""
    from dastlib.preparation.models import PreparationSettings

    return PreparationSettings.model_validate((org or {}).get("preparation") or {})


def check_budget_default(org):
    """The org-wide ceiling on checks one run populates, or None when the org declares none.

    None rather than a number, so the caller — not this reader — owns the engine's built-in fallback:
    a target override and the launch parameter both outrank the org value, and a fallback returned here
    would sit at the wrong precedence.
    """
    value = ((org or {}).get("checks") or {}).get("max_per_run")
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def integration_policy(org):
    """What this organisation declares about how integrators read the engine."""
    from dastlib.domain.integration_models import IntegrationPolicy

    return IntegrationPolicy.model_validate((org or {}).get("integration") or {})


def oob_server(org):
    """The interactsh server this organisation's callback channels register against, or "".

    Declared here rather than left to the client's own config file, because the client's built-in
    default is six public domains picked at random and a config file that is absent or owned by
    another account restores that default silently. The engine passes this on the argv and then
    refuses a registration under any other zone, so a fallback cannot report itself as a working
    channel. Empty means the organisation declares none and the client's own default applies.
    """
    return str(((org or {}).get("oob") or {}).get("interactsh_server") or "").strip().lower()


def oob_token_ref(org):
    """The credentials-store KEY of that server's shared token, or "".

    The key rather than the secret, because this is also what a check receives: an invocation line is
    echoed into the job message and the activity log, so the value there would be a credential in a
    log. A check resolves the key the way it resolves an account key.
    """
    return str(((org or {}).get("oob") or {}).get("token_ref") or "").strip()


def oob_token(org, creds_path):
    """The shared token the interactsh server requires from a registering client, or "".

    A self-hosted server runs with a token so that strangers cannot register channels on it — an open
    one is a free callback service for anybody who finds it. The token is a secret, so this file names
    only the credentials-store ref and the value lives in the store, which is also what puts it in front
    of the redactor. Empty means the organisation runs no token, which is the case for a public server.
    """
    ref = oob_token_ref(org)
    if not ref:
        return ""
    store = load_credentials_store(creds_path) or {}
    entry = store.get(ref)
    return str((entry or {}).get("secret") or "") if isinstance(entry, dict) else ""


#: What the credentials-store entry naming the relay carries. Closed, for the reason
#: `OPERATOR_INFRASTRUCTURE` is: a misspelled field would read as "this organisation cannot stage", and
#: every check needing a served file would settle `inconclusive` for the wrong reason.
STAGE_TRANSPORT = ("host", "user", "key", "root", "listener_unit", "ntlm_logs")


class StageTransportInvalid(Exception):
    """The credentials-store entry for the relay names something outside the closed set."""


def oob_stage_ref(org):
    """The credentials-store KEY of how to reach the relay's document root, or "".

    A key rather than the values, for the reason `oob_token_ref` is one: `org.yaml` is committed, and a
    relay's address and login are not ours to publish.
    """
    return str(((org or {}).get("oob") or {}).get("stage_ref") or "").strip()


def stage_transport(org, creds_path):
    """Where the relay's document root is and how to reach it, as a mapping; `{}` when undeclared.

    A payload that makes the target FETCH AND PARSE a file needs bytes behind the path, and the relay
    serves them from a directory on a host that is deliberately NOT the scanning host. So the engine
    needs a way in, and it is declared rather than derived: the SSH address is not always the callback
    zone, and an organisation may run the relay without granting the scanning host any access at all —
    in which case this is empty and `dast oob stage` refuses by name instead of a check reporting a
    `safe` about a file the target never received.
    """
    ref = oob_stage_ref(org)
    if not ref:
        return {}
    store = load_credentials_store(creds_path) or {}
    entry = store.get(ref)
    if entry is None:
        raise StageTransportInvalid(f"`oob.stage_ref` names `{ref}`, which the credentials store does not hold")
    if not isinstance(entry, dict):
        raise StageTransportInvalid(f"the credentials-store entry `{ref}` is not a mapping")
    unknown = sorted(key for key in entry if key not in STAGE_TRANSPORT and not key.startswith("_"))
    if unknown:
        raise StageTransportInvalid(
            f"the credentials-store entry `{ref}` names {', '.join(unknown)}, which this engine does "
            f"not read; it reads {', '.join(STAGE_TRANSPORT)}"
        )
    return {key: str(entry.get(key) or "").strip() for key in STAGE_TRANSPORT}


#: Infrastructure the organisation runs itself, which the callback relay cannot stand in for. Closed,
#: like `AWS_PROFILE_SOURCES`: a typo in `org.yaml` would otherwise read as "this organisation runs
#: none of it", and every skill declaring the misspelled name would refuse its job for the wrong reason.
OPERATOR_INFRASTRUCTURE = (
    "listener_host",
    "listener_port",
    "responder_host",
    "dns_zone",
    "ns_ip",
    "idp_host",
    "idp_realm",
)


class OperatorInfrastructureInvalid(Exception):
    """The `operator` block names something outside the closed set."""


def operator_infrastructure(org):
    """The organisation's own listener, delegated nameserver and identity provider, or {} when it runs none.

    This is one fact per organisation rather than per check. Central resolution prevents an unresolved
    placeholder from turning an unreachable operator service into a false safe result.
    """
    block = (org or {}).get("operator") or {}
    if not block:
        return {}
    if not isinstance(block, dict):
        raise OperatorInfrastructureInvalid("operator must be a mapping of field name to value")
    unknown = sorted(set(block) - set(OPERATOR_INFRASTRUCTURE))
    if unknown:
        raise OperatorInfrastructureInvalid(
            f"operator declares {unknown}; it holds only {', '.join(OPERATOR_INFRASTRUCTURE)}"
        )
    return {
        name: str(block.get(name) or "").strip()
        for name in OPERATOR_INFRASTRUCTURE
        if str(block.get(name) or "").strip()
    }


def aws_profiles(org):
    """Every AWS profile the organisation declares, by name.

    No block means none are declared, which is the normal state for an organisation that uses no AWS.
    A profile named anywhere else — a target spec, a scenario key, a deployment variable — is then a
    configuration error, so a forgotten declaration cannot pass as "no AWS needed".
    """
    block = ((org or {}).get("aws") or {}).get("profiles")
    if not block:
        return {}
    if not isinstance(block, dict):
        raise AwsProfilesInvalid("aws.profiles must be a mapping of profile name to its settings")
    profiles = {}
    for name, settings in block.items():
        if not isinstance(settings, dict):
            raise AwsProfilesInvalid(f"aws profile {name!r} must be a mapping")
        source = str(settings.get("source") or "")
        if source not in AWS_PROFILE_SOURCES:
            raise AwsProfilesInvalid(
                f"aws profile {name!r} declares source {source!r}; it must be one of " + ", ".join(AWS_PROFILE_SOURCES)
            )
        profiles[str(name)] = AwsProfile(
            name=str(name),
            source=source,
            settings={key: value for key, value in settings.items() if key != "source"},
        )
    return profiles


def org_config_path(project_root, env=None):
    env = os.environ if env is None else env
    override = env.get("DAST_ORG_CONFIG")
    if override:
        return override
    return os.path.join(resolve_instance_root(project_root, env), "dast", "config", "org.yaml")


def load_org_config(project_root, env=None):
    """Return the org config dict, or {} when the file is absent/unreadable/invalid."""
    try:
        return require_org_config(project_root, env)
    except OrgConfigUnreadable:
        return {}


def require_org_config(project_root, env=None):
    """The org config dict, refusing a file that is there and cannot be used; absent or empty is {}.

    The gateway and the scan runner ask this once, as they start: read as {}, such a file would drop the
    organisation's check cap and nothing would say so.
    """
    path = org_config_path(project_root, env)
    if not path or yaml is None or not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except OSError as error:
        raise OrgConfigUnreadable(f"organisation config {path} cannot be read: {error.strerror}") from error
    except Exception:
        # The parser's own message quotes the line it stopped on, so it is not repeated.
        raise OrgConfigUnreadable(f"organisation config {path} is not valid YAML") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise OrgConfigUnreadable(f"organisation config {path} must be a mapping")
    return data
