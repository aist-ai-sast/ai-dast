#!/usr/bin/env python3
"""Report Docker bridge ranges that collide with ranges this host must keep reaching.

Reads the planned ranges and the declared must-reach list from argv, the host's own routes and the
daemon's existing bridges from the host, and prints one JSON object on stdout. It rules on nothing
and exits 0 whatever it finds: the caller asserts on `overlaps`, so the failure carries Ansible's
message rather than a traceback.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys

# A route through one of these belongs to the daemon, so the range behind it is what we are judging
# rather than something the host must reach. Without this a bridge matches the route it created.
_DOCKER_LINK_PREFIXES = ("docker", "br-", "veth")


def _run(argv: list[str]) -> str:
    """The command's stdout, or an empty string where the command or its tool is absent."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def _networks(values, source: str) -> list[tuple[ipaddress.IPv4Network, str]]:
    out = []
    for value in values:
        try:
            out.append((ipaddress.ip_network(value, strict=False), source))
        except ValueError:
            continue
    return out


def host_routed_networks() -> list[tuple[ipaddress.IPv4Network, str]]:
    """Prefixes the host routes over something that is not a Docker link."""
    found = []
    for line in _run(["ip", "-4", "route", "show"]).splitlines():
        fields = line.split()
        if not fields or fields[0] in {"default", "unreachable", "blackhole", "prohibit"}:
            continue
        device = fields[fields.index("dev") + 1] if "dev" in fields else ""
        if device.startswith(_DOCKER_LINK_PREFIXES):
            continue
        found.extend(_networks([fields[0]], f"host route via {device or 'unknown link'}"))
    return found


def docker_bridge_networks() -> list[tuple[ipaddress.IPv4Network, str]]:
    """Subnets the daemon's bridge networks hold right now."""
    names = [name for name in _run(["docker", "network", "ls", "--format", "{{.Name}}"]).split() if name]
    if not names:
        return []
    raw = _run(["docker", "network", "inspect", *names])
    try:
        inspected = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        return []
    found = []
    for network in inspected:
        if network.get("Driver") != "bridge":
            continue
        for config in (network.get("IPAM") or {}).get("Config") or []:
            subnet = config.get("Subnet")
            if subnet:
                found.extend(_networks([subnet], f"docker network {network.get('Name', '?')}"))
    return found


def overlaps(
    claimed: list[tuple[ipaddress.IPv4Network, str]],
    protected: list[tuple[ipaddress.IPv4Network, str]],
) -> list[dict[str, str]]:
    return [
        {"claimed": str(taken), "claimed_by": by, "protects": str(reserved), "protected_as": why}
        for taken, by in claimed
        for reserved, why in protected
        if taken.version == reserved.version and taken.overlaps(reserved)
    ]


def main(argv: list[str]) -> int:
    plan = json.loads(argv[1])
    reserved = _networks(plan.get("reserved", []), "declared in dast_docker_reserved_networks")
    planned = _networks(plan.get("planned", []), "this deployment's declared Docker address plan")
    existing = docker_bridge_networks()

    # The plan is judged against everything the host must reach; the bridges that already exist are
    # judged against the declared list alone, because each one owns the route it created.
    report = {
        "overlaps": overlaps(planned, reserved + host_routed_networks()) + overlaps(existing, reserved),
        "existing_bridges": [str(network) for network, _ in existing],
    }
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
