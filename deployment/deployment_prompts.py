#!/usr/bin/env python3
"""
Interactive authoring for the DAST gateway deployment config.

Hand-writing the deployment config is the single largest source of failed deployments: a bind
interface that does not exist on the target, an address that belongs to another NIC, a target
name that was never opted into the integration contract, or an AWS profile whose SSO session
expired months ago. Every one of those is knowable before the playbook runs.

This module asks for each field, offers the values the target host actually reports, and refuses
to write a file that ``deployment_config`` would later reject. It stays free of side effects
beyond reading its inputs and writing the file it was asked to produce: the facts about the
target are collected by the deployment wrapper over SSH and handed in as JSON, so the contract
owner never grows a network dependency of its own.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from deployment_config import (
    _OPTIONAL_FIELDS,
    _REQUIRED_FIELDS,
    DEFAULT_AUTONOMOUS_POLICY,
    DeploymentConfigError,
    GatewayDeploymentConfig,
)
from gateway_config import _INTEGRATION_CAPABILITIES, TLSMode


class DeploymentPromptAborted(RuntimeError):
    """The operator ended the session, or a blocking precondition was left unresolved."""


@dataclass(frozen=True, slots=True)
class TargetFacts:
    """What the deployment wrapper observed on the target host over SSH."""

    interfaces: tuple[str, ...] = ()
    addresses_by_interface: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    aws_profiles: Mapping[str, str] = field(default_factory=dict)
    docker_version: str = ""
    compose_version: str = ""
    claude_authenticated: bool | None = None
    port_443_free: bool | None = None
    legacy_gateway_service_active: bool | None = None
    collected: bool = False

    @classmethod
    def unavailable(cls) -> TargetFacts:
        """Facts for an offline session: every answer is accepted on syntax alone."""
        return cls()

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> TargetFacts:
        if not isinstance(payload, Mapping):
            msg = "target facts must be an object"
            raise DeploymentConfigError(msg)
        addresses = payload.get("addresses_by_interface") or {}
        if not isinstance(addresses, Mapping):
            msg = "target facts addresses_by_interface must be an object"
            raise DeploymentConfigError(msg)
        profiles = payload.get("aws_profiles") or {}
        if not isinstance(profiles, Mapping):
            msg = "target facts aws_profiles must be an object"
            raise DeploymentConfigError(msg)
        return cls(
            interfaces=tuple(payload.get("interfaces") or ()),
            addresses_by_interface={
                str(name): tuple(str(value) for value in values or ())
                for name, values in addresses.items()
            },
            aws_profiles={str(name): str(state) for name, state in profiles.items()},
            docker_version=str(payload.get("docker_version") or ""),
            compose_version=str(payload.get("compose_version") or ""),
            claude_authenticated=payload.get("claude_authenticated"),
            port_443_free=payload.get("port_443_free"),
            legacy_gateway_service_active=payload.get("legacy_gateway_service_active"),
            collected=True,
        )

    def all_addresses(self) -> tuple[str, ...]:
        return tuple(
            address for values in self.addresses_by_interface.values() for address in values
        )


@dataclass(frozen=True, slots=True)
class Precondition:
    """One host-side prerequisite, with the exact command that resolves it."""

    label: str
    satisfied: bool
    blocking: bool
    remedy: str


def evaluate_preconditions(
    facts: TargetFacts,
    *,
    ssh_user: str,
    minimum_docker: str = "24.0",
    minimum_compose: str = "2.20",
) -> tuple[Precondition, ...]:
    """
    Turn observed host state into a checklist with actionable remedies.

    Blocking entries stop the session: a config written against a host that cannot run the
    stack only moves the failure to a later, slower step.
    """
    if not facts.collected:
        return ()

    checks = [
        Precondition(
            label=f"Docker Engine >= {minimum_docker}",
            satisfied=_version_at_least(facts.docker_version, minimum_docker),
            blocking=True,
            remedy="On the target host: sudo apt-get update && sudo apt-get install --yes docker.io",
        ),
        Precondition(
            label=f"Docker Compose plugin >= {minimum_compose}",
            satisfied=_version_at_least(facts.compose_version, minimum_compose),
            blocking=True,
            remedy="On the target host: sudo apt-get install --yes docker-compose-plugin",
        ),
        Precondition(
            label="TCP 443 free for the HTTPS edge",
            satisfied=facts.port_443_free is not False,
            blocking=True,
            remedy=(
                "Something already listens on 443. Stop the previous TLS front end first, "
                "for example: cd <old-repo>/deployment/triage/tls && docker compose down"
            ),
        ),
        Precondition(
            label="No legacy host dast-gateway.service running",
            satisfied=facts.legacy_gateway_service_active is not True,
            blocking=True,
            remedy=(
                "The replaced host install is still active. On the target host: "
                "sudo systemctl disable --now dast-gateway.service"
            ),
        ),
        Precondition(
            label="Claude Code authenticated for the scan runner",
            satisfied=facts.claude_authenticated is not False,
            blocking=False,
            remedy=(
                f"For a native Claude backend, log in as {ssh_user} on the target host: claude login. "
                "A configured compatible backend does not require that login. "
                "Run dast model-check as the runner account to check the selected backend before deployment."
            ),
        ),
    ]
    return tuple(checks)


def _version_at_least(observed: str, minimum: str) -> bool:
    if not observed:
        return False

    def parts(value: str) -> tuple[int, ...]:
        numbers = []
        for chunk in value.split("."):
            digits = "".join(iter_digits(chunk))
            numbers.append(int(digits) if digits else 0)
        return tuple(numbers)

    def iter_digits(chunk: str):
        for character in chunk:
            if not character.isdigit():
                break
            yield character

    return parts(observed) >= parts(minimum)


def role_default(name: str) -> Any:
    """The value the gateway role applies when a deployment states none.

    Read from `defaults/main.yml` rather than restated here, because that file is what Ansible
    actually applies: a second literal in this module is a number that can come to disagree with the
    deployed one, and a wizard that offers a value the role does not use is worse than no offer.
    """
    defaults = Path(__file__).resolve().parent / "roles" / "dast_gateway" / "defaults" / "main.yml"
    try:
        values = yaml.safe_load(defaults.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise DeploymentConfigError(f"the gateway role's defaults are unreadable: {defaults}") from error
    if not isinstance(values, Mapping) or name not in values:
        raise DeploymentConfigError(f"the gateway role declares no default for {name}")
    return values[name]


def target_specs_dir(repository_root: Path, instance_root: str = "") -> Path:
    """The layout's target-spec directory for this engine checkout and the instance the operator named."""
    from dastlib.layout import resolve_project_layout

    env = {**os.environ, "DAST_PROJ": str(repository_root)}
    if instance_root:
        env["DAST_INSTANCE_ROOT"] = instance_root
    return Path(resolve_project_layout(env).target_specs_dir)


def integration_ready_targets(specs_dir: Path) -> dict[str, bool]:
    """Map every known target spec to whether it opted into the integration contract."""
    discovered: dict[str, bool] = {}
    for spec_path in sorted(specs_dir.glob("*/target.yaml")):
        try:
            spec = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if not isinstance(spec, Mapping):
            continue
        name = spec.get("name") or spec_path.parent.name
        integration = spec.get("integration")
        enabled = bool(isinstance(integration, Mapping) and integration.get("enabled"))
        discovered[str(name)] = enabled
    return discovered


def target_opt_in_help(specs_dir: Path, name: str) -> str:
    spec_path = specs_dir / name / "target.yaml"
    return (
        f"Target {name!r} has no enabled integration contract. Add an integration block to "
        f"{spec_path} with enabled: true, its repository_keys, parameters and autonomous policy, "
        "then re-run this helper. A target is never opted in implicitly."
    )


class ProfileState(StrEnum):
    """What `collect_target_facts.sh` reports for one AWS profile; `UNKNOWN` is a profile it did not list."""

    VALID = "valid"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


def aws_profile_help(profile: str, state: str, *, runner_user: str) -> str:
    if state == ProfileState.VALID:
        return ""
    return (
        f"AWS profile {profile!r} reports {state!r}. Log in once as {runner_user} on the target "
        f"host: aws sso login --sso-session <session-name>. The keepalive timer and the scan "
        "runner both run as this user, so the session must live under its own ~/.aws — logging "
        "in as any other account (including the deploy/SSH user) refreshes nothing. The timer "
        "only refreshes an already-established session; it cannot create one."
    )


@dataclass(frozen=True, slots=True)
class Question:
    """One config field, its prompt, and how a typed answer is produced from free text."""

    name: str
    prompt: str
    parse: Callable[[str], Any]
    default: Callable[[dict[str, Any]], Any] | None = None
    choices: Callable[[dict[str, Any], TargetFacts], Sequence[str]] | None = None
    asked_when: Callable[[dict[str, Any]], bool] | None = None
    note: str = ""


def _parse_text(value: str) -> str:
    return value.strip()


def _parse_int(value: str) -> int:
    try:
        return int(value.strip())
    except ValueError as error:
        msg = "expected a whole number"
        raise DeploymentConfigError(msg) from error


#: Returns a field to the role where Enter would keep the value an earlier config wrote.
_TO_ROLE = "-"


def _or_role(parse: Callable[[str], Any]) -> Callable[[str], Any]:
    """`parse` for a field the role answers when the config leaves it out."""
    return lambda value: "" if value.strip() in ("", _TO_ROLE) else parse(value)


def _parse_bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"y", "yes", "true", "1"}:
        return True
    if normalized in {"n", "no", "false", "0", ""}:
        return False
    msg = "expected yes or no"
    raise DeploymentConfigError(msg)


def _parse_list(value: str) -> list[str]:
    return [item.strip() for item in value.replace(",", " ").split() if item.strip()]


def _parse_stage_keys(value: str) -> list[dict[str, str]]:
    """`<public key> [from=<addresses>]` entries separated by `;`, as the relay's key list."""
    entries = []
    for chunk in (part.strip() for part in value.split(";")):
        if not chunk:
            continue
        words = chunk.split()
        source = ""
        if words and words[-1].startswith("from="):
            source = words.pop()[len("from="):]
        entry = {"key": " ".join(words)}
        if source:
            entry["from"] = source
        entries.append(entry)
    return entries


def _provided_certificate(answers: dict[str, Any]) -> bool:
    return answers.get("dast_gateway_tls_mode") == TLSMode.PROVIDED_CERTIFICATE


def _wants_triage(answers: dict[str, Any]) -> bool:
    """The triage stack is optional; the questions after the first only apply once it is wanted."""
    return bool(answers.get("dast_triage_domain"))


def _wants_log_shipping(answers: dict[str, Any]) -> bool:
    """Same shape as the triage stack: no endpoint, no shipper, and no questions about one."""
    return bool(answers.get("dast_log_shipper_endpoint"))


def _wants_metrics(answers: dict[str, Any]) -> bool:
    return bool(answers.get("dast_metrics_scraper_cidr"))


QUESTIONS: tuple[Question, ...] = (
    Question("dast_gateway_host", "Target host to deploy to (SSH reachable)", _parse_text),
    Question("dast_gateway_ssh_user", "SSH user on the target host", _parse_text),
    Question(
        "dast_gateway_fqdn",
        "DNS name AIST will use for the gateway",
        _parse_text,
        note="Must be a DNS name, not an IP: the TLS certificate is issued for it.",
    ),
    Question(
        "dast_gateway_bind_interface",
        "Interface the HTTPS edge binds to",
        _parse_text,
        choices=lambda _answers, facts: facts.interfaces,
        note="Usually the VPN interface, so the gateway is not exposed on a public NIC.",
    ),
    Question(
        "dast_gateway_bind_address",
        "Address on that interface",
        _parse_text,
        choices=lambda answers, facts: facts.addresses_by_interface.get(
            answers.get("dast_gateway_bind_interface", ""), facts.all_addresses(),
        ),
    ),
    Question(
        "dast_gateway_tls_mode",
        "TLS mode",
        _parse_text,
        # `.value`: the answers are written by `yaml.safe_dump`, which refuses a `str` subclass.
        default=lambda _answers: TLSMode.INTERNAL_CA.value,
        choices=lambda _answers, _facts: tuple(mode.value for mode in TLSMode),
        note="internal_ca stands up a private ACME CA; provided_certificate uses your own PEM pair.",
    ),
    Question(
        "dast_gateway_certificate_path",
        "Absolute path to the server certificate on the target host",
        _parse_text,
        asked_when=_provided_certificate,
    ),
    Question(
        "dast_gateway_private_key_path",
        "Absolute path to the matching private key on the target host",
        _parse_text,
        asked_when=_provided_certificate,
    ),
    Question(
        "dast_gateway_ca_bundle_path",
        "Absolute path to a CA bundle (blank for the system trust store)",
        _parse_text,
        default=lambda _answers: "",
        asked_when=_provided_certificate,
    ),
    Question(
        "dast_gateway_install_root",
        "Installation root on the target host",
        _parse_text,
        default=lambda _answers: "/opt/dast-integration",
        note="Choose a path outside any existing checkout so old reports are never touched.",
    ),
    Question(
        "dast_gateway_service_user",
        "Unprivileged POSIX user that owns gateway files",
        _parse_text,
        default=lambda _answers: "dast-gateway",
    ),
    Question(
        "dast_runner_user",
        "Operator's own POSIX user that runs scans on the host",
        _parse_text,
        note=(
            "Must be a real, already-existing login account distinct from the gateway service "
            "user — it needs an authenticated Claude Code CLI and the operator's own AWS SSO "
            "session, neither of which the locked-down service account can hold."
        ),
    ),
    Question(
        "dast_runner_home",
        "That operator's home directory on the target host",
        _parse_text,
        default=lambda answers: (
            f"/home/{answers['dast_runner_user']}" if answers.get("dast_runner_user") else ""
        ),
    ),
    Question(
        "dast_runner_path",
        "PATH for the runner unit and the scan sessions it launches (blank: the role's own; -: drop the value shown)",
        _or_role(_parse_text),
        note=(
            "A scan resolves its tools through PATH at run time, and systemd supplies a minimal one "
            "that omits the runner account's own bin directories. Without them an autonomous run "
            "silently loses every per-user tool install that the same scenario run interactively has. "
            "The role's default adds the runner home's go/bin, .local/bin and nvm node bin directory to "
            "the system directories; state a value only for a host whose tools live elsewhere. Answered "
            "here, the value is written into the config and REPLACES the role default whole from then "
            "on — so name every directory the account's tools live in, node's included."
        ),
    ),
    Question(
        "dast_runner_project_root",
        "Engine checkout used by the host runner",
        _parse_text,
        note=(
            "Contains engine code, skills and shared runbooks. Instance data can live separately; "
            "the instance's org.yaml selects the existing external credential store through creds_path."
        ),
    ),
    Question(
        "dast_runner_instance_root",
        "Instance directory containing dast/config and dast/targets (blank to use the engine checkout)",
        _parse_text,
        note="Use a separate directory for an independent instance or an organisation's target repository.",
    ),
    Question(
        "dast_runner_session_capacity",
        "Maximum agent sessions allowed concurrently inside one DAST run",
        _parse_int,
        default=lambda _answers: role_default("dast_runner_session_capacity"),
        note=(
            "This is in-run check/validation/report concurrency. Independent DAST runs remain bounded "
            "separately by dast_gateway_max_concurrent_runs. Investigating sessions stay serial below "
            "it whatever you set: the research reservation admits one session that works a target "
            "at a time, because they share the stand and the callback channel. What this bound "
            "governs is how many of the contracts exempt from that reservation — reports, repairs "
            "and the two skill reviews, none of which reach a target — overlap."
        ),
    ),
    # The four below are blank by default rather than showing the role's value: the cores follow the host's size, and
    # a value written into the config stays when the host is resized or the role's default changes.
    Question(
        "dast_host_reserved_cpus",
        "Cores the host keeps for itself while DAST works (blank: the role's own; -: drop the value shown)",
        _or_role(_parse_int),
        note="The role reserves two cores of eight or more, one of four to seven, none below that.",
    ),
    Question(
        "dast_host_reserved_memory_percent",
        "Percent of memory the host keeps for itself while DAST works (blank: the role's own; -: drop the value shown)",
        _or_role(_parse_int),
    ),
    Question(
        "dast_host_reserved_network_percent",
        "Percent of the line the host keeps free while DAST works (blank: the role's own; -: drop the value shown)",
        _or_role(_parse_int),
        note="The deployment measures the line's speed itself. 0 sets no network limit.",
    ),
    Question(
        "dast_workload_cpu_weight",
        "CPU weight of DAST, against 100 for the host's other work (blank: the role's own; -: drop the value shown)",
        _or_role(_parse_int),
    ),
    # The out-of-band callback relay. Every field is optional and empty by default: a deployment with
    # no relay leaves them blank and the `oob` play is simply never asked for.
    Question(
        "oob_relay_host",
        "Address of the out-of-band callback relay, blank if there is none",
        _parse_text,
        default=lambda _answers: "",
        note=(
            "A separate public host running interactsh-server, authoritative for the callback zone. "
            "It cannot be the scanning host: the callback comes FROM THE TARGET, inbound from the "
            "Internet, and the scanning host is behind NAT. It must also not be a target, because a "
            "listener on one contaminates that target's own evidence."
        ),
    ),
    Question(
        "oob_relay_ssh_user",
        "SSH user on the callback relay",
        _parse_text,
        default=lambda _answers: "root",
    ),
    Question(
        "oob_relay_zone",
        "DNS zone delegated to the callback relay",
        _parse_text,
        default=lambda _answers: "",
        note=(
            "For example cdn.example.com. Its parent must carry an NS record pointing at a name whose "
            "A record is the relay's address. This has to equal `oob.interactsh_server` in "
            "dast/config/org.yaml: the engine refuses a registration under any other zone, so a "
            "mismatch surfaces as an unusable channel rather than as wrong evidence."
        ),
    ),
    Question(
        "oob_relay_public_ip",
        "Public address the relay's zone resolves to",
        _parse_text,
        default=lambda _answers: "",
        note="What the parent zone's glue record points at, and what a target connects back to.",
    ),
    Question(
        "oob_relay_contact",
        "Contact address shown on the relay's landing page",
        _parse_text,
        default=lambda _answers: "",
        note=(
            "A defender who investigates a callback reaches that page. Naming a real contact is what "
            "turns an incident into a question; a domain with no page turns it into someone's night."
        ),
    ),
    Question(
        "oob_relay_ftp",
        "Run the relay's FTP listener (port 21/990)",
        _parse_bool,
        default=lambda _answers: True,
        note=(
            "A payload whose only observable is a MOUNT needs it. Its interactions carry the client's "
            "address, so a callback can be tied to the target that made it."
        ),
    ),
    Question(
        "oob_relay_smb",
        "Run the relay's SMB listener (port 445)",
        _parse_bool,
        default=lambda _answers: False,
        note=(
            "Interactsh's SMB observer is separate from the NTLM endpoint below. It carries no "
            "attributable client address, so enable it only when that protocol-level signal is needed."
        ),
    ),
    Question("oob_relay_responder", "Run the programmable HTTP responder (8080/8443)",
             _parse_bool, default=lambda _answers: True,
             note="Provides redirect, chain and slow-response primitives used by checks."),
    Question("oob_relay_ntlm", "Run the NTLM capture endpoint (445)",
             _parse_bool, default=lambda _answers: True,
             note="Provides attributable UNC coercion evidence; captures remain on the relay."),
    Question("oob_relay_jndi", "Run the JNDI referral endpoint (1389)",
             _parse_bool, default=lambda _answers: True,
             note="Provides the LDAP referral used by JNDI checks."),
    Question("oob_relay_listener", "Run the raw TCP listener", _parse_bool,
             default=lambda _answers: True,
             note="Records chosen-port and reverse-connection evidence."),
    Question(
        "oob_relay_stage_authorized_keys",
        "Scanning hosts' staging keys (`<public key> from=<address>`, `;`-separated)",
        _parse_stage_keys,
        default=lambda _answers: [],
        note=(
            "Each scanning host that stages files here or reads its captures logs in with its own key. "
            "Bind each to that host's egress address; the scanning host's deployment fails until it is listed."
        ),
    ),
    Question("saml_idp_enabled", "Run an identity provider on the relay (9443)", _parse_bool,
             default=lambda _answers: False,
             note=("An IdP we control is what makes a target's federation flow testable end to end: "
                   "without one, a claim about an assertion stops at being unable to log in.")),
    Question(
        "saml_idp_hostname",
        "Public name the identity provider answers on",
        _parse_text,
        default=lambda answers: (
            f"idp.{answers['oob_relay_zone']}" if answers.get("oob_relay_zone") else ""
        ),
        note=("One level under the relay's zone, so the wildcard certificate the relay already "
              "maintains covers it; a deeper name fails the handshake."),
    ),
    Question(
        "dast_gateway_port",
        "Internal gateway port behind the TLS edge",
        _parse_int,
        default=lambda _answers: 8771,
        note="Not published on the host; only the HTTPS edge is reachable.",
    ),
    Question(
        "dast_gateway_edge_port",
        "Host port to publish the HTTPS edge on",
        _parse_int,
        default=lambda _answers: 443,
        note=(
            "443 by default; choose another (e.g. 8443) when 443 on the bind address is already "
            "taken by a co-located TLS server. AIST connects to https://<fqdn>:<this port>."
        ),
    ),
    Question(
        "dast_gateway_integrator_name",
        "Name for the AIST integrator credential",
        _parse_text,
        note="Identifies the AIST installation in provider audit records.",
    ),
    Question(
        "dast_gateway_allowed_cidrs",
        "Source networks allowed to call the gateway (space or comma separated)",
        _parse_list,
        note="The AIST worker egress, or its VPN range. Requests from anywhere else are refused.",
    ),
    Question(
        "dast_gateway_allowed_targets",
        "Targets this integrator may scan (blank for an empty installation)",
        _parse_list,
        default=lambda _answers: "",
    ),
    Question(
        "dast_gateway_capabilities",
        "Gateway capabilities this integrator may use (blank for none)",
        _parse_list,
        default=lambda _answers: "",
        choices=lambda _answers, _facts: _INTEGRATION_CAPABILITIES,
        note="Being allowed to start a scan grants none of these; each is granted here deliberately.",
    ),
    Question(
        "dast_gateway_aws_sso_profiles",
        "AWS SSO profiles to keep warm (blank for none)",
        _parse_list,
        default=lambda _answers: "",
    ),
    Question(
        "dast_gateway_rotate_token",
        "Issue a new integrator token on this run?",
        _parse_bool,
        default=lambda _answers: False,
        note="Answer yes only when you intend to re-onboard AIST with a fresh bundle.",
    ),
    Question(
        "dast_gateway_max_concurrent_runs",
        "Maximum simultaneous scans (shared SQLite history, git mirrors, and AWS session)",
        _parse_int,
        default=lambda _answers: 1,
    ),
    # The triage stack. Blank for the first question leaves the whole stack out, and the rest are
    # skipped with it — a host can carry the gateway alone.
    Question(
        "dast_gateway_runtime_root",
        "Absolute path for the gateway's history, run spool and reports (blank for the install "
        "root's own runtime; set it to the scan working tree to keep one store on this host)",
        _parse_text,
    ),
    Question(
        "dast_triage_domain",
        "Hostname for the triage board's TLS edge (blank to deploy no triage stack)",
        _parse_text,
    ),
    Question(
        "dast_triage_acme_email",
        "Contact address the triage stack's internal ACME account registers with",
        _parse_text,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_edge_port",
        "Host port the triage edge binds (must differ from the gateway's)",
        _parse_int,
        default=lambda _answers: 443,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_runtime_root",
        "Absolute path the triage board reads run history and reports from (blank for the role's "
        "own default; on a host being migrated this is the tree the previous stack served)",
        _parse_text,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_uid",
        "Numeric uid the triage containers run as (must own the runtime tree they read)",
        _parse_int,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_gid",
        "Numeric gid for the same account",
        _parse_int,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_initialise_new_ca",
        "May this host create a NEW certificate authority? Answer no when migrating a host that "
        "already has one — yes replaces the root your browsers and system trust",
        _parse_bool,
        default=lambda _answers: False,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_ca_name",
        "Certificate authority name (preserve the existing name; blank for the role default)",
        _parse_text,
        asked_when=_wants_triage,
    ),
    Question(
        "dast_triage_ca_trust_filename",
        "System trust-store .crt filename (preserve the existing filename; blank for the role default)",
        _parse_text,
        asked_when=_wants_triage,
    ),
    # Log shipping. Blank for the first question leaves the host shipping nothing, and skips the rest.
    Question(
        "dast_log_shipper_endpoint",
        "HTTPS ingest URL of the log platform this host ships its records to (blank to ship none)",
        _parse_text,
    ),
    Question(
        "dast_log_shipper_tenant",
        "Tenant the log platform expects, sent as X-Scope-OrgID (blank for a single-tenant one)",
        _parse_text,
        asked_when=_wants_log_shipping,
    ),
    Question(
        "dast_log_shipper_require_delivery",
        "Fail a deploy when the shipper is not delivering? Answer no while the network path to "
        "the endpoint is still being opened",
        _parse_bool,
        default=lambda _answers: False,
        asked_when=_wants_log_shipping,
    ),
    # Metrics scrape. Blank leaves the metrics port unpublished and issues no scraper certificate.
    Question(
        "dast_metrics_scraper_cidr",
        "Source CIDR(s) the metrics scraper will connect from, space-separated if more than one "
        "(blank to publish no metrics port)",
        _parse_text,
    ),
    Question(
        "dast_metrics_require_client_cert",
        "Enforce the pinned client certificate on the metrics edge? Answer no only as a temporary "
        "bridge for a scraper that has not wired the certificate in yet — the address restriction "
        "above is then the only guard",
        _parse_bool,
        default=lambda _answers: True,
        asked_when=_wants_metrics,
    ),
    # Ranges no Docker bridge may take. Asked rather than discovered: the ones worth protecting are
    # the ones this host does not route yet, which nothing on it can find.
    Question(
        "dast_docker_reserved_networks",
        "Networks this host must keep reaching that it does not route yet — a camera wall, a lab "
        "segment, anything behind a gateway or VPN that comes up later — space-separated CIDRs "
        "(blank for none)",
        _parse_list,
        default=lambda _answers: "",
        note="A Docker bridge placed on one of these swallows it: the bridge is on-link and beats "
             "the default route, so those hosts go silent instead of refusing. The deploy refuses "
             "the collision instead.",
    ),
    Question(
        "apt_pins_strict",
        "Take the reproducible package slice — exact versions from the dated Kali snapshot mirror? "
        "Answer no where that mirror is unreachable, which takes the live rolling mirror and its "
        "current versions instead",
        _parse_bool,
        default=lambda _answers: True,
        note="snapshot.kali.org has no DNS record from some hosts; there, only no can provision.",
    ),
    Question(
        "dast_data_root",
        "Mount point of the data disk that /opt and the runner home are bind-mounted from "
        "(blank where the system disk holds them)",
        _parse_text,
        note=(
            "The toolchain under /opt and the runner home take tens of GB. With a data disk named here, the "
            "deployment adds both bind mounts and fails, naming the operator step, when either already "
            "holds data that is not on the data disk. The disk itself must already be mounted there."
        ),
    ),
)


def _covered_fields() -> set[str]:
    """Fields this helper can produce, including the one it fills from a reviewed default."""
    return {question.name for question in QUESTIONS} | {"dast_gateway_autonomous_policy"}


def run_interactive_session(
    *,
    ask: Callable[[str], str],
    emit: Callable[[str], None],
    facts: TargetFacts,
    repository_root: Path,
    previous: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Ask for every field, then return a mapping that already passed the real validator."""
    previous = dict(previous or {})
    answers: dict[str, Any] = {}

    preconditions = evaluate_preconditions(
        facts,
        ssh_user=str(previous.get("dast_gateway_ssh_user", "the deploy user")),
    )
    _report_preconditions(preconditions, emit=emit)

    if not facts.collected:
        emit(
            "Target facts were not collected, so interface, address and AWS answers cannot be "
            "checked against the host. Values are validated for shape only.",
        )

    for question in QUESTIONS:
        if question.asked_when is not None and not question.asked_when(answers):
            continue
        # Targets live in the instance, which is answered before the target questions.
        specs_dir = target_specs_dir(repository_root, str(answers.get("dast_runner_instance_root") or ""))
        answers[question.name] = _ask_until_valid(
            question,
            ask=ask,
            emit=emit,
            facts=facts,
            answers=answers,
            previous=previous,
            known_targets=integration_ready_targets(specs_dir),
            specs_dir=specs_dir,
        )

    answers = {
        name: value for name, value in answers.items()
        if value not in ("", []) or name == "dast_gateway_allowed_targets"
    }
    # A key the engine's vocabulary no longer has is dropped rather than carried forward: the deploy
    # submits this policy to `ensure-integrator`, which refuses an unknown key — mid-play, after the app
    # tree is already updated.
    carried = dict(previous.get("dast_gateway_autonomous_policy") or DEFAULT_AUTONOMOUS_POLICY)
    answers["dast_gateway_autonomous_policy"] = {
        key: value for key, value in carried.items() if key in DEFAULT_AUTONOMOUS_POLICY
    }

    for profile in answers.get("dast_gateway_aws_sso_profiles", []):
        message = aws_profile_help(
            profile,
            facts.aws_profiles.get(profile, ProfileState.UNKNOWN.value),
            runner_user=str(answers.get("dast_runner_user", "")),
        )
        if message:
            emit(message)

    _validate(answers, facts)
    _refuse_on_blocking_preconditions(
        evaluate_preconditions(facts, ssh_user=str(answers["dast_gateway_ssh_user"])),
    )
    return answers


def _report_preconditions(preconditions: Sequence[Precondition], *, emit: Callable[[str], None]) -> None:
    for check in preconditions:
        mark = "ok  " if check.satisfied else ("BLOCK" if check.blocking else "warn ")
        emit(f"[{mark}] {check.label}")
        if not check.satisfied:
            emit(f"        {check.remedy}")


def _refuse_on_blocking_preconditions(preconditions: Sequence[Precondition]) -> None:
    blocking = [check.label for check in preconditions if check.blocking and not check.satisfied]
    if blocking:
        msg = (
            "Refusing to write a deployment config while the target host cannot run the stack: "
            + ", ".join(blocking)
        )
        raise DeploymentPromptAborted(msg)


def _ask_until_valid(
    question: Question,
    *,
    ask: Callable[[str], str],
    emit: Callable[[str], None],
    facts: TargetFacts,
    answers: dict[str, Any],
    previous: Mapping[str, Any],
    known_targets: Mapping[str, bool],
    specs_dir: Path,
) -> Any:
    choices = tuple(question.choices(answers, facts)) if question.choices else ()
    default = previous.get(question.name)
    if default is None and question.default is not None:
        default = question.default(answers)
    if isinstance(default, list):
        default = " ".join(str(item) for item in default)

    if question.note:
        emit(f"  {question.note}")
    if choices:
        emit(f"  known values: {', '.join(choices)}")

    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        raw = ask(f"{question.prompt}{suffix}: ")
        if not raw.strip() and default is not None:
            raw = str(default)
        try:
            value = question.parse(raw)
        except DeploymentConfigError as error:
            emit(f"  {error}")
            continue
        problem = _field_problem(
            question.name,
            value,
            facts=facts,
            known_targets=known_targets,
            specs_dir=specs_dir,
        )
        if problem:
            emit(f"  {problem}")
            continue
        return value


def _field_problem(
    name: str,
    value: Any,
    *,
    facts: TargetFacts,
    known_targets: Mapping[str, bool],
    specs_dir: Path,
) -> str:
    """Field-local checks that produce a better message than the whole-config validator would."""
    # An empty list means the probe could not enumerate that kind of fact on this host, not
    # that nothing exists. Enforcing membership against it would reject every possible answer.
    if name == "dast_gateway_bind_interface" and facts.interfaces and value not in facts.interfaces:
        return f"{value!r} is not present on the target host."
    if name == "dast_gateway_allowed_targets":
        unknown = [item for item in value if item not in known_targets]
        if unknown:
            return f"unknown target spec(s): {', '.join(unknown)}"
        not_opted_in = [item for item in value if not known_targets[item]]
        if not_opted_in:
            return " ".join(target_opt_in_help(specs_dir, item) for item in not_opted_in)
    if name == "dast_gateway_aws_sso_profiles" and facts.aws_profiles:
        unknown = [item for item in value if item not in facts.aws_profiles]
        if unknown:
            return f"profile(s) not configured on the target host: {', '.join(unknown)}"
    return ""


def _validate(answers: Mapping[str, Any], facts: TargetFacts) -> None:
    addresses = set(facts.all_addresses())
    interfaces = set(facts.interfaces)
    GatewayDeploymentConfig.from_mapping(
        answers,
        available_addresses=addresses or None,
        available_interfaces=interfaces or None,
    )


def write_config(answers: Mapping[str, Any], output: Path) -> None:
    """Persist a config that already validated, preserving the documented field order."""
    ordered = {name: answers[name] for name in _field_order() if name in answers}
    output.write_text(
        "---\n" + yaml.safe_dump(ordered, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )


def _field_order() -> tuple[str, ...]:
    return (*(question.name for question in QUESTIONS), "dast_gateway_autonomous_policy")


def load_facts(path: Path | None) -> TargetFacts:
    if path is None:
        return TargetFacts.unavailable()
    return TargetFacts.from_mapping(json.loads(path.read_text(encoding="utf-8")))


def known_config_fields() -> set[str]:
    """The contract this helper must stay in step with."""
    return set(_REQUIRED_FIELDS) | set(_OPTIONAL_FIELDS)
