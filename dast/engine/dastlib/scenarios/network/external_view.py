"""External exposure collection for the network scenario."""

from __future__ import annotations

import concurrent.futures
import os
import re
import sys
from dataclasses import asdict, dataclass
from enum import StrEnum

from dastlib import kernel as kernel_mod
from dastlib.recon import internet_view as internet_view_mod
from dastlib.run import snapshot_aws as snapshot_aws_mod
from dastlib.scenarios.network import (
    assets as assets_mod,
    models as models_mod,
)


class Exclusion(StrEnum):
    """Why a resolved name was left out of the external view, in the order the view counts them."""

    INTERNAL_ONLY = "internal-only"
    CDN_SHARED = "cdn-shared"
    TARPIT = "tarpit"
    NO_PORTS = "no-ports"
    LOOKUP_FAILED = "lookup-failed"
    UNRESOLVED = "unresolved"


def _lowered(values):
    """The strings of one AWS answer, lower-cased; a nested list contributes its strings too."""
    found = set()
    for value in values or []:
        if isinstance(value, str):
            found.add(value.lower())
        elif isinstance(value, list):
            found.update(entry.lower() for entry in value if isinstance(entry, str))
    return found


#: The regional AWS calls that publish an address or an internet-facing name: service, operation,
#: request parameters, projection, and whether the answer is an address (else a load-balancer name).
_REGIONAL_PUBLIC_SURFACE = (
    ("ec2", "describe-instances",
     {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]},
     "Reservations[].Instances[].PublicIpAddress", True),
    ("ec2", "describe-addresses", None, "Addresses[].PublicIp", True),
    ("elbv2", "describe-load-balancers", None, "LoadBalancers[?Scheme=='internet-facing'].DNSName", False),
    ("elb", "describe-load-balancers", None, "LoadBalancerDescriptions[?Scheme=='internet-facing'].DNSName", False),
)


def _aws_public_addresses(profiles):
    """Return public addresses and aliases declared by the configured AWS accounts."""
    addresses, alb_dns, cloudfront_aliases = set(), set(), set()
    for profile in profiles or []:
        inventory = snapshot_aws_mod.AWSInventory(profile)
        regions = inventory.query("ec2", "describe-regions", region="us-east-1", projection="Regions[].RegionName")
        if regions is None:
            print(
                f"perimeter-external-view: AWS profile '{profile}' unavailable — skipping cross-check"
                + (f": {inventory.last_failure}" if inventory.last_failure else "")
            )
            continue
        for region in regions:
            for service, operation, parameters, projection, is_address in _REGIONAL_PUBLIC_SURFACE:
                answer = inventory.query(
                    service, operation, region=region, parameters=parameters, projection=projection,
                )
                (addresses if is_address else alb_dns).update(_lowered(answer))
        cloudfront_aliases.update(
            _lowered(inventory.query("cloudfront", "list-distributions",
                                     projection="DistributionList.Items[].Aliases.Items[]"))
        )
    return addresses, alb_dns, cloudfront_aliases


@dataclass(frozen=True, slots=True)
class ResolvedName:
    """One candidate name's public DoH answer. `addrs` is None when every resolver failed, and empty
    when the name resolves to no address."""

    cnames: list[str]
    addrs: list[str] | None


@dataclass(frozen=True)
class ExternalViewCollection:
    names: tuple[str, ...]
    resolved: dict[str, ResolvedName]
    observed: dict
    public_ips: tuple[str, ...]
    internal_only: tuple[str, ...]


def _candidate_names(candidate_files):
    names = set()
    for path in candidate_files:
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    host = assets_mod.normalize_host(line)
                    if host and not assets_mod.is_ip_or_cidr(host):
                        names.add(host)
        except OSError as error:
            print(f"perimeter-external-view: cannot read {path}: {error}")
    return tuple(sorted(names))


def _collect_external_view(names, *, workers):
    print(f"perimeter-external-view: resolving {len(names)} name(s) via public DoH")
    resolved = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for name, (cnames, addresses) in zip(names, pool.map(internet_view_mod.resolve_public, names), strict=True):
            resolved[name] = ResolvedName(cnames or [], addresses)
    public_ips = tuple(
        sorted(
            {
                address
                for entry in resolved.values()
                for address in (entry.addrs or [])
                if assets_mod.address_kind(address) == assets_mod.AddressKind.PUBLIC
            }
        )
    )
    internal_only = tuple(
        sorted(
            name
            for name, entry in resolved.items()
            if entry.addrs
            and all(assets_mod.address_kind(address) != assets_mod.AddressKind.PUBLIC for address in entry.addrs)
        )
    )
    print(
        f"perimeter-external-view: {len(public_ips)} public address(es); "
        f"{len(internal_only)} name(s) resolve only inside"
    )
    observed = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for address, info in zip(
            public_ips,
            pool.map(internet_view_mod.observed_ports, public_ips),
            strict=True,
        ):
            observed[address] = info
    unreachable_lookups = [address for address, info in observed.items() if info is None]
    if unreachable_lookups:
        print(
            f"perimeter-external-view: {len(unreachable_lookups)} InternetDB lookup(s) failed — "
            "those addresses carry no observed-port evidence"
        )
    return ExternalViewCollection(names, resolved, observed, public_ips, internal_only)


def _exposure_filters(config):
    matcher = assets_mod.shared_edge_matcher(config.get("shared_edge_patterns"))
    keyword_re = re.compile(
        str(
            config.get("high_value_name_pattern")
            or r"(admin|manage|console|dash|panel|portal|auth|sso|login|oauth|account|pay|"
            r"billing|licens|api|gateway|internal|vpn|git|jenkins|jira|confluence|grafana|"
            r"kibana|prometheus|monitor|elastic|redis|db|sql|mongo|backup|dev|test|stage|"
            r"uat|qa|demo|beta|legacy|debug|jmx|rmi|solr|nexus|harbor|registry|docker|k8s|"
            r"kube|rancher|argo|vault|consul|minio|ftp|smtp|mail|webmail|status|swagger|"
            r"graphql|upload|file|share|origin)"
        ),
        re.I,
    )
    return matcher, keyword_re


def _endpoint_for(name, entry, *, observed, matcher, keyword_re, aws_addresses, cloudfront_aliases):
    public = [address for address in (entry.addrs or []) if address in observed and observed[address]]
    if not public:
        if not entry.addrs:
            return None, Exclusion.UNRESOLVED
        if any(address in observed for address in entry.addrs):
            return None, Exclusion.LOOKUP_FAILED
        return None, ""
    ports, vulns, cpes, kinds = set(), set(), set(), set()
    host = assets_mod.HostKind.HOST
    for address in public:
        info = observed[address] or {}
        kind = assets_mod.host_kind(info.get("ports"), info.get("hostnames"), info.get("cpes"), matcher)
        kinds.add(kind)
        if kind == host:
            ports.update(info.get("ports") or [])
            vulns.update(info.get("vulns") or [])
            cpes.update(info.get("cpes") or [])
    if host not in kinds:
        return None, Exclusion.CDN_SHARED if assets_mod.HostKind.CDN_SHARED in kinds else Exclusion.TARPIT
    if not ports:
        return None, Exclusion.NO_PORTS
    advertised = {
        "name": name,
        "ips": public,
        "ports": sorted(ports),
        "non_web_ports": sorted(port for port in ports if port not in assets_mod.WEB_PORTS),
        "vulns": sorted(vulns),
        "cpes": sorted(cpes),
        "role": assets_mod.service_role(name),
        "aws_owned": any(address in aws_addresses for address in public),
        "cloudfront_alias": name in cloudfront_aliases,
        "keyword": bool(keyword_re.search(name)),
    }
    return models_mod.PerimeterEndpoint(**advertised, score=assets_mod.exposure_score(advertised)), ""


def _project_endpoints(collection, config, *, aws_addresses, cloudfront_aliases):
    matcher, keyword_re = _exposure_filters(config)
    excluded = {reason: 0 for reason in Exclusion} | {Exclusion.INTERNAL_ONLY: len(collection.internal_only)}
    endpoints = []
    for name, entry in collection.resolved.items():
        endpoint, reason = _endpoint_for(
            name,
            entry,
            observed=collection.observed,
            matcher=matcher,
            keyword_re=keyword_re,
            aws_addresses=aws_addresses,
            cloudfront_aliases=cloudfront_aliases,
        )
        if endpoint is None:
            if reason:
                excluded[reason] += 1
        else:
            endpoints.append(endpoint)
    fronting, aliases = {}, {}
    for endpoint in sorted(endpoints, key=lambda row: (-row.score, row.name)):
        key = tuple(sorted(endpoint.ips))
        if key in fronting:
            aliases[key].append(endpoint.name)
        else:
            fronting[key], aliases[key] = endpoint, []
    collapsed = [
        endpoint.model_copy(update={"aliases": aliases[key]}).model_dump(by_alias=True, exclude_unset=True)
        for key, endpoint in sorted(fronting.items(), key=lambda row: (-row[1].score, row[1].name))
    ]
    return endpoints, collapsed, excluded


def cmd_perimeter_external_view(a, context):
    """Measure public resolution and exposure for discovered network assets.

    Public DoH and InternetDB provide the external view; AWS control-plane data identifies
    infrastructure that may be exposed even when probes are inconclusive.
    """
    cfg = assets_mod.perimeter_config(context.org)
    recon_dir = assets_mod.recon_dir(context.operator_workspace_dir)
    os.makedirs(recon_dir, exist_ok=True)

    candidate_files = a.names_file or [
        path
        for path in (
            os.path.join(recon_dir, "subfinder-subs.txt"),
            os.path.join(recon_dir, "assets.txt"),
            os.path.join(recon_dir, "seed-domains.txt"),
        )
        if os.path.exists(path)
    ]
    names = _candidate_names(candidate_files)
    if not names:
        print("perimeter-external-view: no candidate names — run perimeter-discover first")
        sys.exit(2)
    collection = _collect_external_view(names, workers=a.workers)

    aws_profiles = cfg.get("aws_profiles") or ([cfg["route53_profile"]] if cfg.get("route53_profile") else [])
    aws_addresses, aws_alb_dns, cloudfront_aliases = _aws_public_addresses(aws_profiles)
    if aws_addresses or aws_alb_dns:
        print(
            f"perimeter-external-view: AWS publishes {len(aws_addresses)} address(es), "
            f"{len(aws_alb_dns)} internet-facing load balancer(s)"
        )

    endpoints, collapsed, excluded = _project_endpoints(
        collection,
        cfg,
        aws_addresses=aws_addresses,
        cloudfront_aliases=cloudfront_aliases,
    )

    out_path = a.out or assets_mod.external_view_file(context.operator_workspace_dir)
    kernel_mod.jdump(
        out_path,
        {
            "generated_at": kernel_mod.now_iso(),
            "candidates": len(names),
            "resolved": {name: asdict(entry) for name, entry in collection.resolved.items()},
            "observed_ports": collection.observed,
            "internal_only": list(collection.internal_only),
            "excluded": excluded,
            "endpoints": collapsed,
        },
    )
    print(
        f"perimeter-external-view: {len(collapsed)} distinct externally-reachable endpoint(s) "
        f"({len(endpoints)} names) -> {out_path}"
    )
    print(f"  excluded: {excluded}")
    return 0
