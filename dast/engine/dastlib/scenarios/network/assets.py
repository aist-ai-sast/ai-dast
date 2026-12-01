"""Normalize, classify, and rank perimeter assets."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass
from enum import StrEnum

from dastlib import kernel as kernel_mod
from dastlib.domain import host_scope as host_scope_mod

is_ip_or_cidr = host_scope_mod.is_ip_or_cidr
normalize_host = host_scope_mod.normalize_host

# ── Where this scenario's artifacts live ────────────────────────────────────────────────────────
# One owner for these addresses, used by the commands that write them and by the members that read
# them. Composed at each site instead, a reader and a writer disagreed about which directory holds
# the asset pool and the run reported a discovered count of zero, silently, because an absent
# artifact contributes nothing by design.


def recon_dir(workspace_dir):
    """The directory the recon branch writes its artifacts to."""
    return os.path.join(workspace_dir, "perimeter", "recon")


def pool_file(workspace_dir):
    """The normalised asset pool — every domain and IP this run's discovery assembled."""
    return os.path.join(recon_dir(workspace_dir), "assets.json")


def external_view_file(workspace_dir):
    """The externally-reachable endpoints, collapsed so one address set is one endpoint."""
    return os.path.join(recon_dir(workspace_dir), "external-view.json")


def coverage_ledger_file(workspace_dir):
    """Which endpoints this run selected, which it deferred, and why."""
    return os.path.join(recon_dir(workspace_dir), "coverage-ledger.json")


def aggregate_domains(*iterables):
    """Normalize every entry across the given iterables into a sorted, de-duplicated list."""
    seen = set()
    for iterable in iterables:
        for entry in iterable or []:
            host = normalize_host(entry)
            if host:
                seen.add(host)
    return sorted(seen)


def parse_cluster_nodes(payload):
    """Extract host/IP strings from a cluster-node discovery response, defensively.

    Handles the shapes such endpoints return in practice: a list of node strings, a list of node
    objects (host/ip/address/endpoint/url/fqdn keys), or a dict keyed by node name. Any nested
    string that normalizes to a host/IP is collected; everything else is ignored.
    """
    hosts = set()
    _NODE_KEYS = ("host", "ip", "address", "addr", "endpoint", "url", "fqdn", "hostname", "name")

    def _collect(node):
        if isinstance(node, str):
            host = normalize_host(node)
            if host:
                hosts.add(host)
        elif isinstance(node, dict):
            for key in _NODE_KEYS:
                if key in node:
                    _collect(node[key])
        elif isinstance(node, list):
            for item in node:
                _collect(item)

    if isinstance(payload, dict):
        # a "nodes" container is common; else treat the dict's values as nodes
        _collect(payload.get("nodes", list(payload.values())))
    else:
        _collect(payload)
    return sorted(hosts)


def merge_assets(*iterables):
    """Merge all entries into a normalized asset inventory classified by kind.

    Returns {"domains": [...], "ips": [...], "all": [...]} — each sorted and de-duplicated.
    `all` is domains + ips (the flat list a scanner consumes).
    """
    domains = set()
    ips = set()
    for iterable in iterables:
        for entry in iterable or []:
            host = normalize_host(entry)
            if not host:
                continue
            (ips if is_ip_or_cidr(host) else domains).add(host)
    return {
        "domains": sorted(domains),
        "ips": sorted(ips),
        "all": sorted(domains | ips),
    }


def perimeter_config(org_config):
    """The `perimeter:` block from org.yaml (sources for asset discovery), or {} if absent."""
    if not isinstance(org_config, dict):
        return {}
    block = org_config.get("perimeter")
    return block if isinstance(block, dict) else {}


def asset_slug(asset):
    """The slug an asset contributes to a `NET-<slug>-<skill>` floor row id."""
    return re.sub(r"[^a-z0-9]+", "-", str(asset).lower()).strip("-") or "asset"


# --- external-vantage classification -------------------------------------------------
#
# Recon usually runs from inside the org's own network, where split-horizon DNS resolves
# internal-only names and the source address may be treated differently by the target's
# firewall. Neither reflects what an Internet client reaches, so the perimeter's scope has
# to be established from an outside vantage before anything is called "exposed".

# Cloudflare answers on this distinctive spread of alternate HTTP(S) ports; seeing most of
# them at once identifies the address as Cloudflare's shared edge rather than one of our hosts.
CLOUDFLARE_PORTS = frozenset({2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880})
CLOUDFLARE_PORT_QUORUM = 6

# Reverse-DNS fingerprints of shared third-party edges. Ports observed on such an address
# belong to the provider's platform, not to anything we operate, so they are not our surface.
# Extend per-org via org.yaml `perimeter.shared_edge_patterns` rather than editing this list.
SHARED_EDGE_PATTERNS = (
    r"cloudflare",
    r"flyio\.net",
    r"zendesk\.com",
    r"hscoscdn",
    r"hubspot",
    r"fastly",
    r"akamai",
    r"edgekey",
    r"edgesuite",
    r"secureserver\.net",
    r"domaincontrol\.com",
    r"github\.io",
    r"herokudns",
    r"herokuapp",
    r"netlify",
    r"vercel",
    r"wpengine",
    r"shopify",
    r"myshopify",
    r"squarespace",
    r"wixdns",
    r"statuspage",
    r"pantheonsite",
    r"readthedocs",
)

# No real host serves this many distinct ports; such an address is a tarpit or a scanner
# artifact, and counting its ports as exposure would swamp the ranking with noise.
TARPIT_PORT_COUNT = 40

WEB_PORTS = frozenset({80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090})

# Environment/stand and region labels distinguish deployments of the SAME service. Collapsing
# them yields a service role, so a shortlist spends its slots on distinct services instead of
# a dozen copies of one relay across named stands.
_STAND_LABEL = re.compile(
    r"^(test\d*|qa\d*|stage\d*|staging\d*|dev\d*|regress\d*|demo|beta|prod|preprod|uat\d*|"
    r"cloud|cloud-test|cloud-prod|cloud-dev\d*|"
    r"(us|eu|ap|sa|ca|af|me)-(east|west|central|north|south|northeast|southeast|northwest|southwest)-?\d*)$"
)


class AddressKind(StrEnum):
    """Whether a resolved address is routable from the Internet."""

    PUBLIC = "public"
    PRIVATE = "private"
    INVALID = "invalid"


class HostKind(StrEnum):
    """What an Internet-facing address is: one of our testable hosts, a shared edge, or a tarpit."""

    HOST = "host"
    CDN_SHARED = "cdn-shared"
    TARPIT = "tarpit"


def address_kind(value):
    """Classify a resolved address as routable from the Internet or not."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return AddressKind.INVALID
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        return AddressKind.PRIVATE
    return AddressKind.PUBLIC


def shared_edge_matcher(extra_patterns=()):
    """Compiled matcher for shared-edge reverse-DNS/CPE fingerprints."""
    patterns = list(SHARED_EDGE_PATTERNS) + [str(p) for p in (extra_patterns or []) if p]
    return re.compile("(" + "|".join(patterns) + ")", re.I)


def host_kind(ports, hostnames=(), cpes=(), matcher=None):
    """Whether an address is one of our testable hosts, a shared edge, or a tarpit."""
    port_set = {int(p) for p in (ports or []) if str(p).isdigit() or isinstance(p, int)}
    if len(port_set) > TARPIT_PORT_COUNT:
        return HostKind.TARPIT
    if len(port_set & CLOUDFLARE_PORTS) >= CLOUDFLARE_PORT_QUORUM:
        return HostKind.CDN_SHARED
    matcher = matcher or shared_edge_matcher()
    haystack = " ".join(list(hostnames or []) + list(cpes or [])).lower()
    if haystack and matcher.search(haystack):
        return HostKind.CDN_SHARED
    return HostKind.HOST


def service_role(name):
    """Collapse a hostname to its service role by dropping stand and region labels.

    `relay.test1.cloud.example.com` and `relay.qa.cloud.example.com` are one service on two stands, so
    both reduce to `relay.example.com`. But when stripping would leave nothing above the registrable
    domain the leftmost label IS the service identity, not a stand — `demo.example.com` and
    `beta.example.com` are separate services, and merging them would hide one behind the
    other in a per-role slice.
    """
    labels = str(name).split(".")
    if len(labels) <= 2:
        return str(name)
    subdomain, registrable = labels[:-2], labels[-2:]  # never strip inside the registrable domain
    kept = [label for label in subdomain if not _STAND_LABEL.match(label)]
    if not kept:
        kept = subdomain[:1]
    return ".".join(kept + registrable)


def exposure_score(entry):
    """Rank an externally-reachable endpoint by how much attack surface it advertises.

    Deliberately coarse: it orders a shortlist, it does not judge severity. Non-web ports and
    scanner-flagged CVEs dominate because they mark surface a plain web hunt would not reach.
    """
    non_web = [p for p in (entry.get("ports") or []) if p not in WEB_PORTS]
    score = 0
    if non_web:
        score += 40 + 12 * min(len(non_web), 5)
    if entry.get("vulns"):
        score += 25
    if entry.get("keyword"):
        score += 15
    score += 5 * min(len(entry.get("ports") or []), 6)
    if entry.get("aws_owned"):
        score += 8
    return score


# --- coverage ledger -----------------------------------------------------------------
#
# A perimeter target's asset pool is far larger than one run can test in depth, so runs cover
# it in slices. Which slice comes next is decided from what previous runs already recorded,
# so repeated runs converge on full coverage instead of re-testing the same familiar hosts.
# Other scenarios pin one or two fixed hosts and need none of this.


class CoverageDepth(StrEnum):
    """How thoroughly earlier runs covered one asset: its floor checks only, or beyond them."""

    FLOOR = "floor"
    DEEP = "deep"


def asset_slug_of_check_id(check_id, suffixes):
    """Return the asset in ``NET-<asset>-<declared-skill>``, if present."""
    if not check_id or not str(check_id).startswith("NET-"):
        return None
    body = str(check_id)[4:]
    return next((body[: -(len(sfx) + 1)] for sfx in suffixes if body.endswith("-" + sfx)), None)


def skill_suffixes(skills):
    """The declared skills, longest first, so a skill that is a suffix of another cannot shadow it."""
    return sorted((str(skill) for skill in (skills or []) if skill), key=len, reverse=True)


def assets_from_check_ids(check_ids, skills):
    """Return the distinct assets named by network check ids."""
    suffixes = skill_suffixes(skills)
    return {slug for slug in (asset_slug_of_check_id(check_id, suffixes) for check_id in check_ids or ()) if slug}


@dataclass(frozen=True, slots=True)
class AssetCoverage:
    """What earlier runs covered on one asset: when last, with how many distinct checks, and how deep."""

    last_covered: str
    checks: int
    depth: CoverageDepth


def coverage_from_check_ids(rows, skills) -> dict[str, AssetCoverage]:
    """Fold network verdict ids into per-asset coverage."""
    suffixes = skill_suffixes(skills)
    check_ids, last_covered = {}, {}
    for check_id, run_date in rows or []:
        slug = asset_slug_of_check_id(check_id, suffixes)
        if not slug:
            continue
        check_ids.setdefault(slug, set()).add(str(check_id))
        last_covered[slug] = max(last_covered.get(slug, ""), str(run_date or ""))
    floor_width = max(len(suffixes), 1)
    return {
        slug: AssetCoverage(
            last_covered[slug], len(ids), CoverageDepth.DEEP if len(ids) > floor_width else CoverageDepth.FLOOR,
        )
        for slug, ids in check_ids.items()
    }


def _days_between(earlier, later):
    """Whole days between two YYYY-MM-DD strings; None when either is unusable."""
    try:
        a = datetime.date.fromisoformat(str(earlier)[:10])
        b = datetime.date.fromisoformat(str(later)[:10])
    except ValueError:
        return None
    return (b - a).days


def exposure_fingerprint(entry):
    """Return a stable digest of exposed ports and identified software."""
    parts = [",".join(str(p) for p in sorted(entry.get("ports") or [])), ",".join(sorted(entry.get("cpes") or []))]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def rank_by_coverage(candidates, coverage, today, recheck_after_days=90, deep_recheck_after_days=180):
    """Rank unseen/changed, due floor, due deep, then cooling assets by exposure and name."""
    ranked = []
    for candidate in candidates or []:
        name = candidate.get("name") or ""
        record = coverage.get(asset_slug(name))
        last = record.last_covered if record else ""
        changed_at = candidate.get("fingerprint_changed_at") or ""
        age = _days_between(last, today) if last else None
        if not last:
            tier, reason = 0, "never covered"
        elif changed_at and changed_at > last:
            tier, reason = 0, f"changed {changed_at} after cover {last}"
        elif record.depth == CoverageDepth.DEEP:
            past = age is not None and age >= deep_recheck_after_days
            tier = 2 if past else 3
            reason = f"deep-covered {last} ({age}d)"
        else:
            past = age is not None and age >= recheck_after_days
            tier = 1 if past else 3
            reason = f"floor-covered {last} ({age}d)"
        ranked.append(
            {
                **candidate,
                "coverage_tier": tier,
                "coverage_reason": reason,
                "last_covered": last,
                "prior_checks": record.checks if record else 0,
                "prior_depth": record.depth if record else "",
                "score": candidate.get("score", exposure_score(candidate)),
            }
        )
    ranked.sort(key=lambda r: (r["coverage_tier"], -r["score"], r["name"]))
    return ranked


def select_scope(ranked, limit, per_role_cap=1):
    """Split a coverage-ranked list into the slice to test now and the rest.

    `per_role_cap` keeps near-identical deployments of one service from consuming the whole
    slice: additional instances of an already-picked role wait until the roles are exhausted.
    """
    limit = max(int(limit or 0), 0)
    selected, deferred, role_counts = [], [], {}
    for entry in ranked or []:
        role = entry.get("role") or service_role(entry.get("name", ""))
        if len(selected) < limit and role_counts.get(role, 0) < max(int(per_role_cap or 1), 1):
            role_counts[role] = role_counts.get(role, 0) + 1
            selected.append({**entry, "role": role})
        else:
            deferred.append({**entry, "role": role})
    # Roles exhausted before the limit was reached — top up with the best deferred entries.
    while len(selected) < limit and deferred:
        selected.append(deferred.pop(0))
    return selected, deferred


def network_floor_rows(assets, skills):
    """Return deterministic, duplicate-free floor rows for each asset/skill pair."""
    rows = []
    seen_ids = set()
    for asset in assets or []:
        slug = asset_slug(asset)
        for skill in skills or []:
            skill = str(skill or "").strip()
            if not skill:
                continue
            row_id = f"NET-{slug}-{skill}"
            if row_id in seen_ids:
                continue
            seen_ids.add(row_id)
            rows.append({"id": row_id, "skill": skill, "scope": str(asset)})
    return rows


#: What may sit either side of an asset name without the match being that asset: the characters a host name is
#: made of mean the match is part of a longer one. Both sides are needed and each drops its own class —
#: `example.com` inside `maps.example.com` on the left, `10.0.0.1` inside `10.0.0.15` on the right. The optional `.`
#: on the right admits one form and one only, the trailing-dot FQDN a resolver prints (`dig example.com.`),
#: while still refusing a longer name that extends the asset by a label. `/` and `:` are outside the class, so
#: `host/path` and `host:port` match regardless — which is also why the guards alone do not settle every pair.
_LEFT_OF_ASSET = r"(?<![A-Za-z0-9.\-_])"
_RIGHT_OF_ASSET = r"(?!\.?[A-Za-z0-9\-_])"


def asset_matcher(names):
    """Compile a case-insensitive whole-asset matcher, longest names first."""
    wanted = sorted({str(name).strip() for name in names if str(name or "").strip()}, key=len, reverse=True)
    if not wanted:
        return None
    alternatives = "|".join(re.escape(name) for name in wanted)
    return re.compile(f"{_LEFT_OF_ASSET}({alternatives}){_RIGHT_OF_ASSET}", re.IGNORECASE)


def matched_assets(text, matcher):
    """The distinct asset names `matcher` finds in `text`, lower-cased, in first-seen order."""
    if not (text and matcher):
        return []
    return kernel_mod.dedup_keep_order(match.group(1).lower() for match in matcher.finditer(text))
