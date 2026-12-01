#!/usr/bin/env python3
"""Fail-closed deployment operations for the DAST integration gateway."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import yaml

# Two levels up to the repository root, then the engine — see the note in dast_runner.py: this is
# derived from the file's depth and so has to move with it.
ENGINE_ROOT = Path(__file__).resolve().parents[2] / "dast" / "engine"
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from dastlib.gateway import integrators  # noqa: E402
from dastlib.layout import resolve_project_layout  # noqa: E402
from dastlib.shared_files import share_file  # noqa: E402
from dastlib.store import db_schema  # noqa: E402


class AdminCommand(StrEnum):
    """The deployment admin subcommands; the parser declares one subparser per member."""

    INSTANCE_PATHS = "instance-paths"
    MIGRATE = "migrate"
    ENSURE_INTEGRATOR = "ensure-integrator"
    VALIDATE_CERTIFICATE = "validate-certificate"
    PROBE = "probe"
    BUNDLE = "bundle"


class DeploymentAdminError(RuntimeError):
    """A deployment operation cannot complete without weakening its guarantees."""


@dataclass(frozen=True)
class TargetMount:
    source: str
    target: str
    type: str = "bind"
    read_only: bool = True


@dataclass(frozen=True)
class InstancePaths:
    targets: str
    bundles: str
    private: str
    sources: str
    schema: str
    target_mounts: tuple[TargetMount, ...]


def instance_paths(
    *, project_root: Path, instance_root: Path, history_root: Path, container_history: Path,
) -> InstancePaths:
    """Resolve instance storage; services mount only the published target trees."""
    layout = resolve_project_layout({
        "DAST_PROJ": str(project_root), "DAST_INSTANCE_ROOT": str(instance_root), "DAST_HIST": str(history_root),
    })
    history = Path(layout.history_dir)
    private = Path(layout.onboarding_host_dir)
    if private.is_relative_to(history) or history.is_relative_to(private):
        raise DeploymentAdminError("runner-private onboarding state cannot be inside the gateway's history mount")
    mounts = {}
    for source in (
        Path(layout.target_specs_dir), Path(layout.target_bundles_dir), Path(layout.target_schema_path).parent,
    ):
        mounts[str(source)] = str(source)
        if source.is_relative_to(history):
            mounts[str(container_history / source.relative_to(history))] = str(source)
    return InstancePaths(
        targets=layout.target_specs_dir,
        bundles=layout.target_bundles_dir,
        private=layout.onboarding_host_dir,
        sources=layout.target_sources_dir,
        schema=str(Path(layout.target_schema_path).parent),
        target_mounts=tuple(TargetMount(source=source, target=target) for target, source in mounts.items()),
    )


def _refuse_world_access(path: Path) -> None:
    """Remove world access when owned; refuse unsafe files owned by another uid."""
    mode = path.stat().st_mode
    if not mode & 0o007:
        return
    if path.stat().st_uid == os.geteuid():
        path.chmod(mode & 0o770)
        return
    raise PermissionError(
        f"{path} is world-accessible and owned by uid {path.stat().st_uid}, not by this process; "
        "narrow it on the host rather than here",
    )


def _atomic_private_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _refuse_world_access(path)
    finally:
        temporary.unlink(missing_ok=True)


def _pending_migrations(connection: sqlite3.Connection, project_root: Path) -> list[Path]:
    table = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
    ).fetchone()
    applied = set()
    if table:
        applied = {row[0] for row in connection.execute("SELECT name FROM schema_migrations")}
    return [
        Path(path) for path in db_schema.migration_paths(str(project_root))
        if Path(path).name not in applied
    ]


def migrate_database(*, project_root: Path, database: Path, backup_dir: Path, now: datetime) -> dict:
    existed = database.is_file() and database.stat().st_size > 0
    database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with sqlite3.connect(database) as connection:
        share_file(database)
        pending = _pending_migrations(connection, project_root)
        backup = None
        if existed and pending:
            timestamp = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
            backup = backup_dir / f"history.db.pre-migrate.{timestamp}"
            temporary = backup.with_name(f".{backup.name}.tmp-{os.getpid()}")
            try:
                with sqlite3.connect(temporary) as destination:
                    connection.backup(destination)
                temporary.chmod(0o600)
                os.replace(temporary, backup)
            finally:
                temporary.unlink(missing_ok=True)
        db_schema.apply_schema(connection, project_root=str(project_root))
    _refuse_world_access(database)
    return {
        "changed": bool(pending),
        "applied": [path.name for path in pending],
        "backup": str(backup) if backup else None,
    }


def ensure_integrator(
    *,
    database: Path,
    name: str,
    cidrs: list[str],
    targets: list[str],
    policy: dict,
    credential_file: Path,
    rotate_token: bool,
    now: datetime,
    capabilities: list[str],
) -> dict:
    with sqlite3.connect(database) as connection:
        record, token, changed = integrators.ensure(
            connection,
            name=name,
            cidrs=cidrs,
            targets=targets,
            policy=integrators.merge_policy(policy),
            expires_at=None,
            now=now.astimezone(UTC).isoformat(),
            rotate_token=rotate_token,
            capabilities=capabilities,
        )
    if token is not None:
        _atomic_private_json(
            credential_file,
            {"integrator_public_id": record["token_public_id"], "token": token},
        )
    return {
        "changed": changed,
        "integrator_public_id": record["token_public_id"],
        "credential_written": token is not None,
    }


def validate_certificate(*, certificate: Path, private_key: Path, fqdn: str) -> None:
    expiry = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-checkend", "86400"],
        capture_output=True,
        check=False,
        timeout=10,
    )
    hostname = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-checkhost", fqdn],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    expected_hostname_result = f"Hostname {fqdn} does match certificate"
    if expiry.returncode != 0 or hostname.returncode != 0 or hostname.stdout.strip() != expected_hostname_result:
        raise DeploymentAdminError("provided certificate is expired, mismatched, or invalid")
    certificate_key = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"],
        capture_output=True,
        check=True,
        timeout=10,
    ).stdout
    private_public_key = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key), "-pubout"],
        capture_output=True,
        check=True,
        timeout=10,
    ).stdout
    if certificate_key != private_public_key:
        raise DeploymentAdminError("provided certificate and private key do not match")


def probe_gateway(
    *,
    connect_address: str,
    port: int,
    fqdn: str,
    token: str,
    ca_bundle: Path | None,
    timeout: float = 10,
) -> dict:
    context = ssl.create_default_context(cafile=str(ca_bundle) if ca_bundle else None)
    with (
        socket.create_connection((connect_address, port), timeout=timeout) as raw_socket,
        context.wrap_socket(raw_socket, server_hostname=fqdn) as tls_socket,
    ):
        certificate = tls_socket.getpeercert(binary_form=True)
        request = (
            f"GET /integrations/v2/ping HTTP/1.1\r\nHost: {fqdn}\r\n"
            f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        tls_socket.sendall(request.encode("ascii"))
        response = http.client.HTTPResponse(tls_socket)
        response.begin()
        body = response.read(64 * 1024)
    if response.status != 200:
        raise DeploymentAdminError(f"gateway v2 probe returned HTTP {response.status}")
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DeploymentAdminError("gateway v2 probe returned invalid JSON") from error
    if payload != {"contract_version": "2.0", "gateway_version": "2.0", "status": "ok"}:
        raise DeploymentAdminError("gateway v2 probe returned an unexpected contract")
    return {"server_fingerprint": f"sha256:{hashlib.sha256(certificate).hexdigest()}"}


def write_onboarding_bundle(
    *,
    credential_file: Path,
    output: Path,
    gateway_url: str,
    ca_bundle: Path | None,
    server_fingerprint: str,
) -> None:
    credentials = json.loads(credential_file.read_text(encoding="utf-8"))
    token = credentials.get("token")
    public_id = credentials.get("integrator_public_id")
    if not isinstance(token, str) or not token.startswith(f"{public_id}."):
        raise DeploymentAdminError("credential result is incomplete")
    ca_pem = ca_bundle.read_text(encoding="utf-8") if ca_bundle else ""
    _atomic_private_json(
        output,
        {
            "bundle_version": 1,
            "ca_bundle": ca_pem,
            "contract_major": 2,
            "gateway_url": gateway_url,
            "integrator_public_id": public_id,
            "server_fingerprint": server_fingerprint,
            "token": token,
        },
    )


def _load_policy(path: Path) -> dict:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or set(payload) != {"autonomous_policy"}:
        raise DeploymentAdminError("policy file must contain only autonomous_policy")
    if not isinstance(payload["autonomous_policy"], dict):
        raise DeploymentAdminError("autonomous_policy must be an object")
    return payload["autonomous_policy"]


def _read_token(path: Path) -> str:
    payload = json.loads(path.read_text(encoding="utf-8"))
    token = payload.get("token")
    if not isinstance(token, str) or "." not in token:
        raise DeploymentAdminError("credential or bundle file does not contain a token")
    return token


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    paths = subcommands.add_parser(AdminCommand.INSTANCE_PATHS)
    paths.add_argument("--project-root", required=True, type=Path)
    paths.add_argument("--instance-root", required=True, type=Path)
    paths.add_argument("--history-root", required=True, type=Path)
    paths.add_argument("--container-history", required=True, type=Path)
    migrate = subcommands.add_parser(AdminCommand.MIGRATE)
    migrate.add_argument("--project-root", required=True, type=Path)
    migrate.add_argument("--database", required=True, type=Path)
    migrate.add_argument("--backup-dir", required=True, type=Path)
    ensure = subcommands.add_parser(AdminCommand.ENSURE_INTEGRATOR)
    ensure.add_argument("--database", required=True, type=Path)
    ensure.add_argument("--name", required=True)
    ensure.add_argument("--cidr", required=True, action="append")
    ensure.add_argument("--target", action="append", default=[])
    ensure.add_argument("--policy", required=True, type=Path)
    ensure.add_argument("--credential-file", required=True, type=Path)
    ensure.add_argument("--capability", action="append", default=[])
    ensure.add_argument("--rotate-token", action="store_true")
    certificate = subcommands.add_parser(AdminCommand.VALIDATE_CERTIFICATE)
    certificate.add_argument("--certificate", required=True, type=Path)
    certificate.add_argument("--private-key", required=True, type=Path)
    certificate.add_argument("--fqdn", required=True)
    probe = subcommands.add_parser(AdminCommand.PROBE)
    probe.add_argument("--connect-address", required=True)
    probe.add_argument("--port", required=True, type=int)
    probe.add_argument("--fqdn", required=True)
    probe.add_argument("--credential-file", required=True, type=Path)
    probe.add_argument("--ca-bundle", type=Path)
    probe.add_argument("--result", required=True, type=Path)
    bundle = subcommands.add_parser(AdminCommand.BUNDLE)
    bundle.add_argument("--credential-file", required=True, type=Path)
    bundle.add_argument("--output", required=True, type=Path)
    bundle.add_argument("--gateway-url", required=True)
    bundle.add_argument("--ca-bundle", type=Path)
    bundle.add_argument("--server-fingerprint", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    now = datetime.now(tz=UTC)
    command = AdminCommand(args.command)
    if command is AdminCommand.INSTANCE_PATHS:
        result = asdict(instance_paths(
            project_root=args.project_root, instance_root=args.instance_root,
            history_root=args.history_root, container_history=args.container_history,
        ))
    elif command is AdminCommand.MIGRATE:
        result = migrate_database(
            project_root=args.project_root,
            database=args.database,
            backup_dir=args.backup_dir,
            now=now,
        )
    elif command is AdminCommand.ENSURE_INTEGRATOR:
        result = ensure_integrator(
            database=args.database,
            name=args.name,
            cidrs=args.cidr,
            targets=args.target,
            policy=_load_policy(args.policy),
            credential_file=args.credential_file,
            rotate_token=args.rotate_token,
            now=now,
            capabilities=args.capability,
        )
    elif command is AdminCommand.VALIDATE_CERTIFICATE:
        validate_certificate(certificate=args.certificate, private_key=args.private_key, fqdn=args.fqdn)
        result = {"valid": True}
    elif command is AdminCommand.PROBE:
        result = probe_gateway(
            connect_address=args.connect_address,
            port=args.port,
            fqdn=args.fqdn,
            token=_read_token(args.credential_file),
            ca_bundle=args.ca_bundle,
        )
        _atomic_private_json(args.result, result)
    else:
        write_onboarding_bundle(
            credential_file=args.credential_file,
            output=args.output,
            gateway_url=args.gateway_url,
            ca_bundle=args.ca_bundle,
            server_fingerprint=args.server_fingerprint,
        )
        result = {"bundle_written": True}
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
