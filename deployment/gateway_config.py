"""Typed values and validation for the DAST gateway deployment config."""

from __future__ import annotations

import ipaddress
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

_ENGINE_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "dast" / "engine"
if str(_ENGINE_SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(_ENGINE_SOURCE_ROOT))

#: Capabilities are read from the engine, like the autonomous-policy defaults beside them: a
#: deployment validating against its own copy would accept a capability the engine refuses, and
#: refuse one it accepts.
from dastlib.domain.policy import (  # noqa: E402
    DEFAULT_POLICY as _ENGINE_DEFAULT_POLICY,
    INTEGRATION_CAPABILITIES as _INTEGRATION_CAPABILITIES,
    without_retired_keys as _without_retired_policy_keys,
)
from dastlib.host_run_spool import HostRunSpoolError, validate_target  # noqa: E402
from dastlib.names import is_plain_name  # noqa: E402

#: What a public key's first word may be.
_PUBLIC_KEY_TYPES = frozenset((
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"))
_REQUIRED_FIELDS = {
    "dast_gateway_host",
    "dast_gateway_ssh_user",
    "dast_gateway_fqdn",
    "dast_gateway_bind_interface",
    "dast_gateway_bind_address",
    "dast_gateway_tls_mode",
    "dast_gateway_install_root",
    "dast_gateway_service_user",
    "dast_gateway_port",
    "dast_gateway_integrator_name",
    "dast_gateway_allowed_cidrs",
    "dast_gateway_allowed_targets",
    "dast_gateway_autonomous_policy",
    "dast_runner_user",
    "dast_runner_home",
    "dast_runner_project_root",
}
_OPTIONAL_FIELDS = {
    "dast_gateway_certificate_path",
    "dast_gateway_private_key_path",
    "dast_gateway_ca_bundle_path",
    "dast_gateway_edge_port",
    "dast_gateway_rotate_token",
    "dast_gateway_capabilities",
    "dast_gateway_aws_sso_profiles",
    "dast_gateway_max_concurrent_runs",
    "dast_gateway_runtime_root",
    "dast_runner_instance_root",
    "dast_runner_path",
    "dast_runner_session_capacity",
    "dast_host_reserved_cpus",
    "dast_host_reserved_memory_percent",
    "dast_host_reserved_network_percent",
    "dast_workload_cpu_weight",
    # The relay zone must equal `oob.interactsh_server`; the engine refuses other zones.
    "oob_relay_host",
    "oob_relay_ssh_user",
    "oob_relay_zone",
    "oob_relay_public_ip",
    "oob_relay_contact",
    "oob_relay_smb",
    "oob_relay_ftp",
    "oob_relay_responder",
    "oob_relay_ntlm",
    "oob_relay_jndi",
    "oob_relay_listener",
    "oob_relay_stage_authorized_keys",
    # The IdP hostname must be covered by the relay's wildcard certificate.
    "saml_idp_enabled",
    "saml_idp_hostname",
    "dast_triage_domain",
    "dast_triage_acme_email",
    "dast_triage_edge_port",
    "dast_triage_initialise_new_ca",
    "dast_triage_ca_name",
    "dast_triage_ca_trust_filename",
    "dast_triage_runtime_root",
    # Triage containers use the uid and gid that own the runtime tree.
    "dast_triage_uid",
    "dast_triage_gid",
    # Snapshot selection and exact package pins are one coupled deployment policy.
    "apt_pins_strict",
    # Mount point of the data disk; /opt and the runner home are bind-mounted from it (role `data_disk`).
    "dast_data_root",
    # The plaintext config names no ingest token; the target credentials store owns it.
    "dast_log_shipper_endpoint",
    "dast_log_shipper_tenant",
    "dast_log_shipper_require_delivery",
    "dast_metrics_scraper_cidr",
    # Client certificates stay required unless the operator explicitly selects the CIDR-only bridge.
    "dast_metrics_require_client_cert",
    # Ranges this site must keep reaching, which no Docker bridge may take. Declared here because the
    # ones worth protecting are the ones the host does not route yet, which nothing can discover.
    "dast_docker_reserved_networks",
}


DEFAULT_AUTONOMOUS_POLICY: dict[str, Any] = {
    key: dict(fields) for key, fields in _ENGINE_DEFAULT_POLICY.items()
}


class DeploymentConfigError(ValueError):
    """A deployment config is unsafe or cannot be interpreted unambiguously."""


class TLSMode(StrEnum):
    INTERNAL_CA = "internal_ca"
    PROVIDED_CERTIFICATE = "provided_certificate"


def _is_posix_user(name):
    """An account name: lower case, no leading digit; one leading underscore is a system account's."""
    return name == name.lower() and not name[0].isdigit() and is_plain_name(
        name.removeprefix("_"), marks="_-", longest=32)


def _required_string(payload: Mapping[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise DeploymentConfigError(f"{name} must be a non-empty string")
    return value.strip()


def _validate_hostname(value: str, *, field: str, fqdn: bool) -> str:
    candidate = value.rstrip(".").lower()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        if fqdn:
            raise DeploymentConfigError(f"{field} fqdn must be a DNS hostname, not an IP address")
        return candidate
    labels = candidate.split(".")
    if len(candidate) > 253 or any(
            not is_plain_name(label, marks="-", longest=63) or label.endswith("-") for label in labels):
        raise DeploymentConfigError(f"{field} is not a valid DNS hostname")
    if fqdn and len(labels) < 2:
        raise DeploymentConfigError(f"{field} fqdn must contain a DNS suffix")
    return candidate


def _absolute_path(payload: Mapping[str, Any], name: str, *, label: str) -> PurePosixPath:
    raw = _required_string(payload, name)
    path = PurePosixPath(raw)
    if not path.is_absolute():
        raise DeploymentConfigError(f"{label} path must be absolute")
    return path


@dataclass(frozen=True, slots=True)
class GatewayDeploymentConfig:
    gateway_host: str
    ssh_user: str
    gateway_fqdn: str
    bind_interface: str
    bind_address: ipaddress.IPv4Address | ipaddress.IPv6Address
    tls_mode: TLSMode
    install_root: PurePosixPath
    service_user: str
    gateway_port: int
    integrator_name: str
    allowed_cidrs: tuple[str, ...]
    allowed_targets: tuple[str, ...]
    autonomous_policy: dict[str, Any]
    runner_user: str
    runner_home: PurePosixPath
    runner_project_root: PurePosixPath
    rotate_token: bool = False
    capabilities: tuple[str, ...] = ()
    aws_sso_profiles: tuple[str, ...] = ()
    max_concurrent_runs: int = 1
    #: Absent means the gateway role's own default applies. This record validates a deployment file
    #: rather than deciding for it, and a number here is a second answer to what the role already
    #: answers — one that stayed at the old value while the role moved.
    runner_session_capacity: int | None = None
    certificate_path: PurePosixPath | None = None
    private_key_path: PurePosixPath | None = None
    ca_bundle_path: PurePosixPath | None = None

    @classmethod
    def from_mapping(
        cls,
        payload: Mapping[str, Any],
        *,
        available_addresses: set[str] | None = None,
        available_interfaces: set[str] | None = None,
    ) -> GatewayDeploymentConfig:
        """Validate one external mapping and return its typed deployment contract."""
        return _GatewayConfigParser(
            payload,
            available_addresses=available_addresses,
            available_interfaces=available_interfaces,
        ).parse(cls)


@dataclass(frozen=True, slots=True)
class _IdentityValues:
    gateway_host: str
    gateway_fqdn: str
    ssh_user: str
    service_user: str
    runner_user: str
    runner_home: PurePosixPath
    runner_project_root: PurePosixPath


@dataclass(frozen=True, slots=True)
class _NetworkValues:
    interface_name: str
    bind_address: ipaddress.IPv4Address | ipaddress.IPv6Address
    tls_mode: TLSMode
    install_root: PurePosixPath
    gateway_port: int
    edge_port: int


@dataclass(frozen=True, slots=True)
class _AccessValues:
    integrator_name: str
    allowed_cidrs: tuple[str, ...]
    allowed_targets: tuple[str, ...]
    autonomous_policy: dict[str, Any]
    rotate_token: bool
    capabilities: tuple[str, ...]
    aws_sso_profiles: tuple[str, ...]
    max_concurrent_runs: int
    runner_session_capacity: int | None


@dataclass(frozen=True, slots=True)
class _TLSPaths:
    certificate: PurePosixPath | None
    private_key: PurePosixPath | None
    ca_bundle: PurePosixPath | None


class _GatewayConfigParser:
    """Validate independent deployment concerns in their original fail-fast order."""

    def __init__(self, payload, *, available_addresses, available_interfaces):
        self.payload = payload
        self.available_addresses = available_addresses
        self.available_interfaces = available_interfaces

    def parse(self, config_type):
        self._validate_shape()
        self._validate_boolean_flags()
        self._validate_stage_authorized_keys()
        identity = self._identity_values()
        self._validate_runner_path()
        self._validate_host_reserve()
        self._validate_docker_reserved_networks()
        network = self._network_values()
        access = self._access_values()
        self._validate_triage(network.edge_port)
        self._validate_log_shipping()
        self._validate_metrics()
        self._validate_runtime_paths()
        tls_paths = self._tls_paths(network.tls_mode)
        return config_type(
            gateway_host=identity.gateway_host,
            ssh_user=identity.ssh_user,
            gateway_fqdn=identity.gateway_fqdn,
            bind_interface=network.interface_name,
            bind_address=network.bind_address,
            tls_mode=network.tls_mode,
            install_root=network.install_root,
            service_user=identity.service_user,
            gateway_port=network.gateway_port,
            integrator_name=access.integrator_name,
            allowed_cidrs=access.allowed_cidrs,
            allowed_targets=access.allowed_targets,
            autonomous_policy=access.autonomous_policy,
            runner_user=identity.runner_user,
            runner_home=identity.runner_home,
            runner_project_root=identity.runner_project_root,
            rotate_token=access.rotate_token,
            capabilities=access.capabilities,
            aws_sso_profiles=access.aws_sso_profiles,
            max_concurrent_runs=access.max_concurrent_runs,
            runner_session_capacity=access.runner_session_capacity,
            certificate_path=tls_paths.certificate,
            private_key_path=tls_paths.private_key,
            ca_bundle_path=tls_paths.ca_bundle,
        )

    def _validate_shape(self):
        if not isinstance(self.payload, Mapping):
            raise DeploymentConfigError("deployment config must be an object")
        unknown = set(self.payload) - _REQUIRED_FIELDS - _OPTIONAL_FIELDS
        if unknown:
            raise DeploymentConfigError(f"unknown deployment config fields: {', '.join(sorted(unknown))}")
        missing = _REQUIRED_FIELDS - set(self.payload)
        if missing:
            raise DeploymentConfigError(f"missing deployment config fields: {', '.join(sorted(missing))}")

    def _validate_stage_authorized_keys(self):
        """Scanning hosts' staging keys for the relay: public keys only, an optional bare `from` list."""
        values = self.payload.get("oob_relay_stage_authorized_keys", [])
        if not isinstance(values, list):
            raise DeploymentConfigError("oob_relay_stage_authorized_keys must be a list")
        for item in values:
            if not isinstance(item, Mapping) or set(item) - {"key", "from"} or not isinstance(item.get("key"), str):
                raise DeploymentConfigError("each oob_relay_stage_authorized_keys entry is {key, from}")
            parts = item["key"].split()
            if len(parts) < 2 or parts[0] not in _PUBLIC_KEY_TYPES:
                raise DeploymentConfigError("oob_relay_stage_authorized_keys holds public keys only")
            source = item.get("from", "")
            if not isinstance(source, str) or any(character.isspace() or character in '"\\' for character in source):
                raise DeploymentConfigError("oob_relay_stage_authorized_keys `from` is a bare address list")

    def _validate_boolean_flags(self):
        flags = (
            "oob_relay_responder",
            "oob_relay_ntlm",
            "oob_relay_jndi",
            "oob_relay_listener",
            "oob_relay_smb",
            "oob_relay_ftp",
            "saml_idp_enabled",
        )
        for flag in flags:
            if flag in self.payload and not isinstance(self.payload[flag], bool):
                raise DeploymentConfigError(f"{flag} must be a boolean")

    def _identity_values(self):
        gateway_host = _validate_hostname(
            _required_string(self.payload, "dast_gateway_host"),
            field="dast_gateway_host",
            fqdn=False,
        )
        gateway_fqdn = _validate_hostname(
            _required_string(self.payload, "dast_gateway_fqdn"),
            field="dast_gateway_fqdn",
            fqdn=True,
        )
        ssh_user = _required_string(self.payload, "dast_gateway_ssh_user")
        service_user = _required_string(self.payload, "dast_gateway_service_user")
        if not _is_posix_user(ssh_user):
            raise DeploymentConfigError("dast_gateway_ssh_user is not a valid POSIX user")
        if service_user == "root" or not _is_posix_user(service_user):
            raise DeploymentConfigError("dast_gateway_service_user must be an unprivileged POSIX user")
        runner_user = _required_string(self.payload, "dast_runner_user")
        if runner_user == "root" or not _is_posix_user(runner_user):
            raise DeploymentConfigError("dast_runner_user must be an unprivileged POSIX user")
        if runner_user == service_user:
            raise DeploymentConfigError(
                "dast_runner_user must be the operator's own account, distinct from dast_gateway_service_user"
            )
        runner_home = _absolute_path(self.payload, "dast_runner_home", label="dast_runner_home")
        runner_project_root = _absolute_path(
            self.payload,
            "dast_runner_project_root",
            label="dast_runner_project_root",
        )
        if runner_project_root == PurePosixPath("/"):
            raise DeploymentConfigError("dast_runner_project_root cannot be the filesystem root")
        return _IdentityValues(
            gateway_host=gateway_host,
            gateway_fqdn=gateway_fqdn,
            ssh_user=ssh_user,
            service_user=service_user,
            runner_user=runner_user,
            runner_home=runner_home,
            runner_project_root=runner_project_root,
        )

    def _validate_host_reserve(self):
        """Check the ranges that hold on every host; whether the cores exist is the role's to check on this one."""
        for name, lowest, highest in (("dast_host_reserved_cpus", 0, None),
                                      ("dast_host_reserved_memory_percent", 0, 99),
                                      ("dast_host_reserved_network_percent", 0, 99),
                                      ("dast_workload_cpu_weight", 1, 10000)):
            if name in self.payload:
                self._bounded_integer(name, self.payload[name], lowest, highest)

    def _validate_docker_reserved_networks(self):
        """Ranges no Docker bridge may take. Refused here so a typo surfaces before the daemon is reconfigured."""
        values = self.payload.get("dast_docker_reserved_networks", [])
        if not isinstance(values, list):
            raise DeploymentConfigError("dast_docker_reserved_networks must be a list of CIDR ranges")
        for value in values:
            if not isinstance(value, str):
                raise DeploymentConfigError("dast_docker_reserved_networks holds CIDR ranges as strings")
            try:
                # Host bits set means the operator wrote an interface address where a range belongs, and
                # a silently widened range protects more than they declared.
                ipaddress.ip_network(value, strict=True)
            except ValueError as error:
                raise DeploymentConfigError(f"dast_docker_reserved_networks entry {value!r}: {error}") from error

    @staticmethod
    def _bounded_integer(name, value, lowest, highest=None):
        if type(value) is not int or value < lowest or (highest is not None and value > highest):
            bound = f"from {lowest} to {highest}" if highest is not None else f"of at least {lowest}"
            raise DeploymentConfigError(f"{name} must be an integer {bound}")
        return value

    def _validate_runner_path(self):
        runner_path = self.payload.get("dast_runner_path")
        if runner_path is None:
            return
        if not isinstance(runner_path, str) or not runner_path.strip():
            raise DeploymentConfigError("dast_runner_path must be a non-empty string")
        if any(character.isspace() for character in runner_path):
            raise DeploymentConfigError("dast_runner_path cannot contain whitespace")
        for entry in runner_path.split(":"):
            if not entry.startswith("/"):
                raise DeploymentConfigError(f"dast_runner_path entry is not an absolute path: {entry or '(empty)'}")

    def _network_values(self):
        interface_name = _required_string(self.payload, "dast_gateway_bind_interface")
        if not is_plain_name(interface_name, marks="_.:-", longest=64):
            raise DeploymentConfigError("dast_gateway_bind_interface is invalid")
        if self.available_interfaces is not None and interface_name not in self.available_interfaces:
            raise DeploymentConfigError("configured bind interface is not present on the target host")
        try:
            bind_address = ipaddress.ip_address(_required_string(self.payload, "dast_gateway_bind_address"))
        except ValueError as error:
            raise DeploymentConfigError("dast_gateway_bind_address is not an IP address") from error
        if bind_address.is_unspecified:
            raise DeploymentConfigError("wildcard bind addresses are forbidden")
        if bind_address.is_multicast:
            raise DeploymentConfigError("multicast bind addresses are forbidden")
        if self.available_addresses is not None and bind_address.compressed not in self.available_addresses:
            raise DeploymentConfigError("configured bind address is not assigned to the target host")
        try:
            tls_mode = TLSMode(_required_string(self.payload, "dast_gateway_tls_mode"))
        except ValueError as error:
            raise DeploymentConfigError("unsupported tls mode") from error
        install_root = _absolute_path(
            self.payload,
            "dast_gateway_install_root",
            label="dast_gateway_install_root",
        )
        if install_root == PurePosixPath("/"):
            raise DeploymentConfigError("dast_gateway_install_root cannot be the filesystem root")
        gateway_port = self._port("dast_gateway_port")
        edge_port = self._port("dast_gateway_edge_port", default=443)
        return _NetworkValues(
            interface_name=interface_name,
            bind_address=bind_address,
            tls_mode=tls_mode,
            install_root=install_root,
            gateway_port=gateway_port,
            edge_port=edge_port,
        )

    def _port(self, name, *, default=None):
        value = self.payload[name] if default is None else self.payload.get(name, default)
        return self._bounded_integer(name, value, 1, 65535)

    def _access_values(self):
        integrator_name = _required_string(self.payload, "dast_gateway_integrator_name")
        allowed_cidrs = self._allowed_cidrs()
        allowed_targets = self._allowed_targets()
        autonomous_policy = self._autonomous_policy()
        rotate_token = self.payload.get("dast_gateway_rotate_token", False)
        if not isinstance(rotate_token, bool):
            raise DeploymentConfigError("dast_gateway_rotate_token must be a boolean")
        profiles = self.payload.get("dast_gateway_aws_sso_profiles", [])
        if (
            not isinstance(profiles, list)
            or any(not is_plain_name(item, marks="_.-", longest=128) for item in profiles)
            or len(set(profiles)) != len(profiles)
        ):
            raise DeploymentConfigError("dast_gateway_aws_sso_profiles must contain unique safe profile names")
        max_runs = self._positive_integer("dast_gateway_max_concurrent_runs", 1)
        session_capacity = self._optional_positive_integer("dast_runner_session_capacity")
        return _AccessValues(
            integrator_name=integrator_name,
            allowed_cidrs=allowed_cidrs,
            allowed_targets=allowed_targets,
            autonomous_policy=autonomous_policy,
            rotate_token=rotate_token,
            capabilities=self._capabilities(),
            aws_sso_profiles=tuple(profiles),
            max_concurrent_runs=max_runs,
            runner_session_capacity=session_capacity,
        )

    def _allowed_cidrs(self):
        values = self.payload["dast_gateway_allowed_cidrs"]
        if not isinstance(values, list) or not values or any(not isinstance(item, str) for item in values):
            raise DeploymentConfigError("dast_gateway_allowed_cidrs must be a non-empty string list")
        try:
            return tuple(str(ipaddress.ip_network(item, strict=False)) for item in values)
        except ValueError as error:
            raise DeploymentConfigError("dast_gateway_allowed_cidrs contains an invalid network") from error

    def _allowed_targets(self):
        values = self.payload["dast_gateway_allowed_targets"]
        refusal = "dast_gateway_allowed_targets must contain unique safe target names"
        if not isinstance(values, list):
            raise DeploymentConfigError(refusal)
        try:
            names = tuple(validate_target(item) for item in values)
        except HostRunSpoolError as error:
            raise DeploymentConfigError(f"{refusal}: {error}") from error
        if len(set(names)) != len(names):
            raise DeploymentConfigError(refusal)
        return names

    def _capabilities(self):
        """Which queue capabilities this integrator is granted; none unless the deployment says so."""
        values = self.payload.get("dast_gateway_capabilities", [])
        if (
            not isinstance(values, list)
            or any(value not in _INTEGRATION_CAPABILITIES for value in values)
            or len(set(values)) != len(values)
        ):
            raise DeploymentConfigError(
                f"dast_gateway_capabilities must be unique values from {_INTEGRATION_CAPABILITIES}"
            )
        return tuple(values)

    def _autonomous_policy(self):
        policy = self.payload["dast_gateway_autonomous_policy"]
        if not isinstance(policy, dict):
            raise DeploymentConfigError("dast_gateway_autonomous_policy must be an object")
        policy = _without_retired_policy_keys(policy)
        retired = sorted(set(policy) - set(DEFAULT_AUTONOMOUS_POLICY))
        for key, fields in policy.items():
            known = DEFAULT_AUTONOMOUS_POLICY.get(key)
            if isinstance(known, dict) and isinstance(fields, dict):
                retired.extend(f"{key}.{field}" for field in sorted(set(fields) - set(known)))
        if retired:
            raise DeploymentConfigError(
                "dast_gateway_autonomous_policy names key(s) the engine no longer has: "
                f"{', '.join(retired)} — remove them from this config before deploying"
            )
        return policy

    def _positive_integer(self, name, default):
        return self._bounded_integer(name, self.payload.get(name, default), 1)

    def _optional_positive_integer(self, name):
        """Validate a bound the deployment may leave to the role, without answering for the role."""
        if name not in self.payload:
            return None
        return self._positive_integer(name, None)

    def _validate_triage(self, gateway_edge_port):
        fields = {"dast_triage_domain", "dast_triage_acme_email"} & set(self.payload)
        if fields and len(fields) != 2:
            missing = {"dast_triage_domain", "dast_triage_acme_email"} - fields
            raise DeploymentConfigError(f"triage config is incomplete: {', '.join(sorted(missing))} must be set too")
        if "dast_triage_domain" in self.payload:
            _validate_hostname(
                _required_string(self.payload, "dast_triage_domain"),
                field="dast_triage_domain",
                fqdn=False,
            )
            acme_email = _required_string(self.payload, "dast_triage_acme_email")
            if "@" not in acme_email or acme_email.startswith("@") or acme_email.endswith("@"):
                raise DeploymentConfigError("dast_triage_acme_email is not an email address")
        edge_port = self._port("dast_triage_edge_port", default=443)
        if edge_port == gateway_edge_port and self.payload.get("dast_triage_domain"):
            raise DeploymentConfigError(
                "dast_triage_edge_port and dast_gateway_edge_port are the same port; the two edges cannot both bind it"
            )
        if "dast_triage_initialise_new_ca" in self.payload and not isinstance(
            self.payload["dast_triage_initialise_new_ca"], bool
        ):
            raise DeploymentConfigError("dast_triage_initialise_new_ca must be true or false")
        if "dast_triage_ca_name" in self.payload:
            _required_string(self.payload, "dast_triage_ca_name")
        if "dast_triage_ca_trust_filename" in self.payload:
            filename = _required_string(self.payload, "dast_triage_ca_trust_filename")
            if PurePosixPath(filename).name != filename or not filename.endswith(".crt"):
                raise DeploymentConfigError("dast_triage_ca_trust_filename must be a .crt filename without directories")

    def _validate_log_shipping(self):
        endpoint = self.payload.get("dast_log_shipper_endpoint", "")
        if not isinstance(endpoint, str):
            raise DeploymentConfigError("dast_log_shipper_endpoint must be a string")
        if endpoint:
            self._validate_log_endpoint(endpoint)
        require_delivery = self.payload.get("dast_log_shipper_require_delivery", False)
        if not isinstance(require_delivery, bool):
            raise DeploymentConfigError("dast_log_shipper_require_delivery must be true or false")
        tenant = self.payload.get("dast_log_shipper_tenant", "")
        if not isinstance(tenant, str):
            raise DeploymentConfigError("dast_log_shipper_tenant must be a string")
        if any(character.isspace() for character in tenant):
            raise DeploymentConfigError("dast_log_shipper_tenant cannot contain whitespace")
        if not endpoint and (tenant or require_delivery):
            raise DeploymentConfigError(
                "log shipping is configured without dast_log_shipper_endpoint, so nothing ships"
            )

    @staticmethod
    def _validate_log_endpoint(endpoint):
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.hostname:
            raise DeploymentConfigError("dast_log_shipper_endpoint must be an https URL naming a host")
        if parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise DeploymentConfigError("dast_log_shipper_endpoint takes a scheme, host, optional port and path only")
        try:
            endpoint_port = parsed.port
        except ValueError as error:
            raise DeploymentConfigError("dast_log_shipper_endpoint names an invalid port") from error
        if endpoint_port == 0:
            raise DeploymentConfigError("dast_log_shipper_endpoint names an invalid port")

    def _validate_metrics(self):
        cidrs = self.payload.get("dast_metrics_scraper_cidr", "")
        if not isinstance(cidrs, str):
            raise DeploymentConfigError("dast_metrics_scraper_cidr must be a string")
        if any(character in "\\n\\r\\t" for character in cidrs):
            raise DeploymentConfigError("dast_metrics_scraper_cidr cannot contain a newline or tab")
        if cidrs:
            for token in cidrs.split(" "):
                if not token:
                    raise DeploymentConfigError(
                        "dast_metrics_scraper_cidr cannot have a leading, trailing or repeated space"
                    )
                try:
                    ipaddress.ip_network(token, strict=False)
                except ValueError as error:
                    raise DeploymentConfigError(f"dast_metrics_scraper_cidr network {token!r} is not valid") from error
        if "dast_metrics_require_client_cert" in self.payload and not isinstance(
            self.payload["dast_metrics_require_client_cert"], bool
        ):
            raise DeploymentConfigError("dast_metrics_require_client_cert must be true or false")

    def _validate_runtime_paths(self):
        if "dast_runner_instance_root" in self.payload:
            instance = _absolute_path(self.payload, "dast_runner_instance_root", label="runner instance root")
            if instance == PurePosixPath("/"):
                raise DeploymentConfigError("dast_runner_instance_root cannot be the filesystem root")
        if "apt_pins_strict" in self.payload and not isinstance(self.payload["apt_pins_strict"], bool):
            raise DeploymentConfigError("apt_pins_strict must be true or false")
        if "dast_data_root" in self.payload:
            data_root = _absolute_path(self.payload, "dast_data_root", label="data disk root")
            if data_root == PurePosixPath("/"):
                raise DeploymentConfigError(
                    "dast_data_root must be the data disk's mount point, not the filesystem root"
                )
        if "dast_gateway_runtime_root" in self.payload:
            runtime_root = _absolute_path(
                self.payload,
                "dast_gateway_runtime_root",
                label="gateway runtime root",
            )
            app_root = self.payload.get("dast_gateway_install_root", "")
            if str(runtime_root).startswith(f"{str(app_root).rstrip('/')}/current"):
                raise DeploymentConfigError(
                    "dast_gateway_runtime_root must not be inside the application tree, which is mounted read-only"
                )
        for identity in ("dast_triage_uid", "dast_triage_gid"):
            self._optional_positive_integer(identity)
        if "dast_triage_runtime_root" in self.payload:
            _absolute_path(
                self.payload,
                "dast_triage_runtime_root",
                label="triage runtime root",
            )

    def _tls_paths(self, tls_mode):
        if tls_mode is TLSMode.PROVIDED_CERTIFICATE:
            certificate = _absolute_path(
                self.payload,
                "dast_gateway_certificate_path",
                label="certificate",
            )
            private_key = _absolute_path(
                self.payload,
                "dast_gateway_private_key_path",
                label="private key",
            )
            ca_bundle = None
            if self.payload.get("dast_gateway_ca_bundle_path"):
                ca_bundle = _absolute_path(
                    self.payload,
                    "dast_gateway_ca_bundle_path",
                    label="CA bundle",
                )
            return _TLSPaths(certificate, private_key, ca_bundle)
        if set(self.payload) & {
            "dast_gateway_certificate_path",
            "dast_gateway_private_key_path",
            "dast_gateway_ca_bundle_path",
        }:
            raise DeploymentConfigError("certificate paths are only valid for provided_certificate tls mode")
        return _TLSPaths(None, None, None)
