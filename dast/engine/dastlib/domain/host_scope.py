"""Dependency-neutral host normalization for engagement boundaries."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import idna

from dastlib.domain.domain_base import comma_values


def named_hosts(scope):
    """The hosts a comma-separated scope names, blanks and surrounding space dropped."""
    return comma_values(scope)


def scope_naming(hosts):
    """The operator-scope string naming exactly these hosts — what `named_hosts` reads back.

    Written here rather than at the one site that composes it, so the format has a single owner: the
    reader already lives in this module, and a writer that spells it elsewhere is a format with two.
    """
    return ",".join(named_hosts(",".join(str(host) for host in hosts or () if host)))


class ScopeNamesNoSingleHost(ValueError):
    """An operator scope names several hosts where the run needs the one host it is about."""


def environment_host(scope):
    """The host a scope pins a run's environment to, or `""` when it names an estate or nothing.

    An estate has no single host, and taking the first entry would put one asset's name on every job a
    run prepares — including the jobs about the others.
    """
    hosts = named_hosts(scope)
    return hosts[0] if len(hosts) == 1 else ""


def run_host(scope, resolved):
    """The host a run is about, given its scope and the host resolved under that scope.

    A scope naming nothing or one host leaves `resolved` standing: it was resolved under that scope and
    carries whatever path the target declares around it. A scope naming an estate pins no host, so
    `resolved` is the target's own declared host — refused rather than carried, because it is an asset
    the operator never named and it would become the plan's default target for every row.
    """
    hosts = named_hosts(scope)
    if len(hosts) > 1 and resolved:
        raise ScopeNamesNoSingleHost(
            f"scope names {len(hosts)} hosts ({', '.join(hosts)}) while this run resolves to the single "
            f"host {resolved!r}, which the scope did not pin — name the one host this run is about"
        )
    return resolved


def _domain_name(value):
    try:
        ascii_name = idna.encode(value, uts46=True, std3_rules=True).decode("ascii")
    except idna.IDNAError:
        return None
    if len(ascii_name) > 253 or "." not in ascii_name:
        return None
    top_level = ascii_name.rpartition(".")[2]
    if len(top_level) < 2 or (not top_level.isalpha() and not top_level.startswith("xn--")):
        return None
    return ascii_name.lower()


def is_ip_or_cidr(value):
    """True if value is a bare IPv4/IPv6 address or CIDR network."""
    text = (value or "").strip()
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_network(text, strict=False)
        return "/" in text
    except ValueError:
        return False


def normalize_host(value):
    """Reduce a URL, host, IP, or CIDR to a normalized host value."""
    normalized = None
    if value is not None:
        text = str(value).strip()
        candidate = text.rstrip(".")
        if candidate and is_ip_or_cidr(candidate):
            normalized = candidate
        elif candidate:
            candidate = candidate.removeprefix("*.")
            try:
                parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
                host = parsed.hostname
                _ = parsed.port
            except ValueError:
                host = None
            if host:
                host = host.rstrip(".").removeprefix("*.")
                normalized = host if is_ip_or_cidr(host) else _domain_name(host)
    return normalized


is_ip_or_cidr.__module__ = "dastlib.scenarios.network.assets"
normalize_host.__module__ = "dastlib.scenarios.network.assets"
