"""Commands implemented by the network scenario."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from enum import StrEnum

from dastlib import kernel as kernel_mod
from dastlib.domain import host_scope as host_scope_mod
from dastlib.recon import internet_view as internet_view_mod
from dastlib.scenarios.base import ScenarioSubcommand
from dastlib.scenarios.network import (
    assets as assets_mod,
    discovery_commands as discovery_commands_mod,
    external_view as external_view_mod,
    models as models_mod,
    selection as selection_mod,
)

SOURCES_FILENAME = discovery_commands_mod.SOURCES_FILENAME
skipped_reasons_of = discovery_commands_mod.skipped_reasons_of
cmd_perimeter_assets = discovery_commands_mod.cmd_perimeter_assets
cmd_perimeter_discover = discovery_commands_mod.cmd_perimeter_discover


cmd_perimeter_external_view = external_view_mod.cmd_perimeter_external_view

_CHECKHOST_API = "https://check-host.net"


class ProbeState(StrEnum):
    """What one external checking node reported for a TCP connect."""

    CONNECTED = "connected"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    NO_ANSWER = "no-answer"


@dataclass(frozen=True, slots=True)
class NodeProbe:
    """One checking node's answer: where it sits, what its connect did, and the round trip it measured."""

    country: str
    state: ProbeState = ProbeState.NO_ANSWER
    rtt: float | None = None


def _node_probe(country, value):
    """Read one node's raw check-host answer: a list whose first entry holds `time` or `error`."""
    answer = value[0] if isinstance(value, list) and value and isinstance(value[0], dict) else {}
    if "time" in answer:
        return NodeProbe(country, ProbeState.CONNECTED, answer.get("time"))
    if "error" in answer:
        return NodeProbe(
            country, ProbeState.TIMEOUT if "time" in str(answer["error"]).lower() else ProbeState.REFUSED
        )
    return NodeProbe(country)


def _checkhost_tcp(host, port, nodes, timeout, poll_interval):
    """Ask public checking nodes to TCP-connect to host:port. Returns (`NodeProbe` per node, meta)."""
    target = f"{host}:{port}"
    request = urllib.request.Request(
        f"{_CHECKHOST_API}/check-tcp?" + urllib.parse.urlencode({"host": target, "max_nodes": nodes}),
        headers={"Accept": "application/json", "User-Agent": internet_view_mod.HTTP_UA},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            submission = json.load(response)
    except Exception as err:
        return None, {"error": str(err)}
    request_id = submission.get("request_id")
    if not request_id:
        return None, {"error": f"service returned no request id: {submission}"}
    node_names = {
        node: (info[1] if isinstance(info, list) and len(info) > 1 else node)
        for node, info in (submission.get("nodes") or {}).items()
    }

    results, waited = {}, 0
    while waited < timeout:
        time.sleep(poll_interval)
        waited += poll_interval
        payload, _status = internet_view_mod.http_json(f"{_CHECKHOST_API}/check-result/{request_id}", timeout=30)
        if payload is None:
            continue
        results = payload
        if results and all(value is not None for value in results.values()):
            break

    outcome = {node: _node_probe(node_names.get(node, node), value) for node, value in (results or {}).items()}
    return outcome, {"request_id": request_id, "report_url": f"{_CHECKHOST_API}/check-report/{request_id}"}


def cmd_perimeter_reachable(a, _context=None):
    """Decide, from OUTSIDE our network, whether a host:port is reachable from the Internet.

    A runner usually executes inside the org's own network, where a firewall may treat its source
    address as privileged and split-horizon DNS resolves internal-only names — so a local connect
    proves nothing about external exposure. This asks a public multi-node service to connect from
    several countries instead. It needs no account, no VPN and no Tor.

    Two measurement errors make a naive reading of that service wrong, and both were observed live:
    some checking nodes sit behind upstreams that SYN-ACK every port, so they report a "successful
    connect" to a closed port — which is why every run also probes a control port that must be
    closed, and discards any node that claims to reach it. And scanning from a network adjacent to
    the target under-reports, because a WAN-scoped port-forward is invisible from inside; that is
    the whole reason this command exists.

    Exit code IS the verdict, so a caller can gate on it: 0 externally reachable, 1 not reachable,
    2 undetermined (the service failed us — never read that as "closed").
    """
    target = f"{a.host}:{a.port}"
    outcome, meta = _checkhost_tcp(a.host, a.port, a.nodes, a.timeout, a.poll_interval)
    if outcome is None:
        print(f"perimeter-reachable {target}: UNDETERMINED — {meta.get('error')}")
        sys.exit(2)

    # Control probe: the same nodes against a port that must be closed. Any node reporting a
    # connect to BOTH is answering from an upstream that accepts everything, and its vote on the
    # real port carries no information.
    control, control_meta = _checkhost_tcp(a.host, a.control_port, a.nodes, a.timeout, a.poll_interval)
    liars = {node for node, probe in (control or {}).items() if probe.state == ProbeState.CONNECTED}

    connected = [p.country for n, p in outcome.items() if p.state == ProbeState.CONNECTED and n not in liars]
    discarded = sorted(
        {outcome[n].country for n in liars if n in outcome and outcome[n].state == ProbeState.CONNECTED}
    )
    refused = [p.country for p in outcome.values() if p.state == ProbeState.REFUSED]
    timed_out = [p.country for p in outcome.values() if p.state == ProbeState.TIMEOUT]
    no_answer = [p.country for p in outcome.values() if p.state == ProbeState.NO_ANSWER]
    reported = len(connected) + len(refused) + len(timed_out) + len(discarded)

    summary = {
        "target": target,
        "control_port": a.control_port,
        "report_url": meta["report_url"],
        "control_report_url": (control_meta or {}).get("report_url"),
        "connected": sorted(connected),
        "discarded_promiscuous": discarded,
        "refused": sorted(refused),
        "timed_out": sorted(timed_out),
        "no_answer": sorted(no_answer),
        "min_nodes": a.min_nodes,
        "per_node": {node: asdict(probe) for node, probe in outcome.items()},
    }
    if a.json_out:
        print(json.dumps(summary, indent=1))
    else:
        print(
            f"perimeter-reachable {target}: connected {len(connected)}/{reported} node(s) "
            f"[{', '.join(sorted(connected)) or 'none'}]"
        )
        if discarded:
            print(
                f"  discarded {len(discarded)} node(s) that also 'connected' to the closed control "
                f"port {a.control_port}: {', '.join(discarded)}"
            )
        if refused or timed_out:
            print(
                f"  refused: {', '.join(sorted(refused)) or 'none'} | "
                f"timed out: {', '.join(sorted(timed_out)) or 'none'}"
            )
        print(f"  evidence: {summary['report_url']}")

    if not reported:
        print("  UNDETERMINED — no node reported in time; this is NOT evidence the port is closed")
        sys.exit(2)
    if len(connected) >= a.min_nodes:
        print(f"  VERDICT: externally reachable ({len(connected)} independent node(s) ≥ min-nodes {a.min_nodes})")
        return 0
    if connected:
        print(
            f"  UNDETERMINED — only {len(connected)} node(s) connected, below min-nodes "
            f"{a.min_nodes}. One node is not proof; re-run with more --nodes."
        )
        sys.exit(2)
    print("  VERDICT: NOT reachable from outside — record it internal-only, not as external exposure")
    sys.exit(1)


def _selection_inputs(arguments, context):
    target_name = arguments.target
    spec = context.load_spec(target_name)
    if spec is None:
        print(f"perimeter-select: target '{target_name}' not found/invalid")
        sys.exit(2)
    recon_dir = assets_mod.recon_dir(context.operator_workspace_dir)
    view_path = arguments.external_view or assets_mod.external_view_file(context.operator_workspace_dir)
    endpoints = kernel_mod.jload(view_path, {}).get("endpoints") or []
    if not endpoints:
        print(f"perimeter-select: no endpoints in {view_path} — run perimeter-external-view first")
        sys.exit(2)
    return target_name, spec, recon_dir, endpoints


def _claimed_hosts(context, target_name):
    claimed = {}
    owned = context.runtime_services().hosts_claimed_by_autonomous_targets(
        context.target_specs_dir,
        exclude=target_name,
    )
    for host, owner in owned.items():
        if normalised := assets_mod.normalize_host(host):
            claimed.setdefault(normalised, owner)
    return claimed


def _write_selection_artifacts(context, arguments, target_name, recon_dir, pool, scope, limit):
    scoped_path = arguments.out or os.path.join(recon_dir, "assets-scoped.json")
    kernel_mod.jdump(scoped_path, assets_mod.merge_assets([entry["name"] for entry in scope.selected]))
    discovery_sources = kernel_mod.jload(os.path.join(recon_dir, SOURCES_FILENAME), {})
    ledger_path = assets_mod.coverage_ledger_file(context.operator_workspace_dir)
    kernel_mod.jdump(
        ledger_path,
        {
            "generated_at": kernel_mod.now_iso(),
            "target": target_name,
            "limit": limit,
            "pool": len(pool.endpoints),
            "candidates": len(scope.ranked),
            "covered_ever": len(pool.coverage),
            "discovery_sources": discovery_sources.get("sources") or [],
            "discovery_sources_skipped": discovery_sources.get("skipped") or [],
            "appeared": list(pool.delta.appeared),
            "changed_exposure": list(pool.delta.changed),
            "vanished": list(pool.delta.vanished),
            "covered_by_other_targets": list(scope.covered_elsewhere),
            "excluded_by_target": list(scope.excluded),
            "selected": list(scope.selected),
            "deferred": list(scope.deferred),
        },
    )
    with open(os.path.join(recon_dir, "assets-scoped.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(entry["name"] for entry in scope.selected) + ("\n" if scope.selected else ""))
    return scoped_path, ledger_path, discovery_sources


def _selection_tags(entry):
    tags = []
    if entry["non_web_ports"]:
        tags.append("nonweb:" + ",".join(map(str, entry["non_web_ports"][:6])))
    if entry["vulns"]:
        tags.append(f"{len(entry['vulns'])}cve")
    software = [cpe.split(":", 2)[-1] for cpe in entry["cpes"] if "elastic_load_balancing" not in cpe]
    if software:
        tags.append("/".join(software[:2]))
    if entry.get("aliases"):
        tags.append(f"+{len(entry['aliases'])}alias")
    return tags


def _render_selection(target_name, pool, scope, *, limit, scoped_path, ledger_path, discovery_sources):
    tiers = {}
    for entry in scope.ranked:
        tiers[entry["coverage_tier"]] = tiers.get(entry["coverage_tier"], 0) + 1
    print(f"perimeter-select [{target_name}] — pool {len(pool.endpoints)}, covered by past runs {len(pool.coverage)}")
    if scope.covered_elsewhere:
        owners = ", ".join(sorted({row["covered_by"] for row in scope.covered_elsewhere}))
        print(
            f"  {len(scope.covered_elsewhere)} endpoint(s) left to their own target ({owners}) — this slice "
            "spends its slots on surface nobody else tests"
        )
    if scope.excluded:
        print(f"  {len(scope.excluded)} endpoint(s) the target excludes are never selected")
    if skipped_reasons := skipped_reasons_of(discovery_sources):
        print(f"  pool was built WITHOUT {', '.join(skipped_reasons)} — this slice is cut from a reduced pool")
    print(
        f"  pool delta vs earlier runs: {len(pool.delta.appeared)} new | "
        f"{len(pool.delta.changed)} changed exposure | {len(pool.delta.vanished)} no longer resolving"
    )
    print(
        f"  never covered {tiers.get(0, 0)} | floor-cooldown elapsed {tiers.get(1, 0)} | "
        f"deep-cooldown elapsed {tiers.get(2, 0)} | still in cooldown {tiers.get(3, 0)}"
    )
    print(f"\nselected {len(scope.selected)} of {limit} requested -> {scoped_path}")
    for index, entry in enumerate(scope.selected, 1):
        print(f"  {index:>3}. {entry['name']:<46} {entry['coverage_reason']:<26} {' | '.join(_selection_tags(entry))}")
    print(f"\ndeferred to a later run: {len(scope.deferred)} (ledger: {ledger_path})")


def cmd_perimeter_select(a, context):
    """Choose the coverage-ranked perimeter slice for this run."""
    target_name, spec, recon_dir, endpoints = _selection_inputs(a, context)

    repository = selection_mod.PerimeterAssetRepository(context.open_db(), target_name)
    run_date = kernel_mod.today()
    pool = selection_mod.reconcile_pool(repository, endpoints, spec.network_check_skills(), run_date)

    claimed = _claimed_hosts(context, target_name)
    excluded = {
        endpoint.name: entry
        for endpoint in pool.endpoints
        if (entry := host_scope_mod.excluded(endpoint.name, spec.exclude))
    }
    limit = a.limit if a.limit is not None else spec.network_scope_setting("default_limit", 10)
    scope = selection_mod.rank_scope(
        pool,
        claimed,
        excluded,
        run_date=run_date,
        limit=limit,
        recheck_after_days=spec.network_scope_setting("recheck_after_days", 90),
        deep_recheck_after_days=spec.network_scope_setting("deep_recheck_after_days", 180),
        per_role_cap=spec.network_scope_setting("per_role_cap", 1),
    )
    scoped_path, ledger_path, discovery_sources = _write_selection_artifacts(
        context,
        a,
        target_name,
        recon_dir,
        pool,
        scope,
        limit,
    )
    _render_selection(
        target_name,
        pool,
        scope,
        limit=limit,
        scoped_path=scoped_path,
        ledger_path=ledger_path,
        discovery_sources=discovery_sources,
    )
    return 0


# ---------------- what these commands are called, and what each accepts ----------------
# Parser configuration and handler travel in one scenario-owned command declaration.


def _configure_assets(parser):
    parser.add_argument(
        "--domains-file",
        dest="domains_file",
        action="append",
        default=[],
        help="file(s) of seed/discovered domains, one per line (repeatable)",
    )
    parser.add_argument(
        "--cluster-file",
        dest="cluster_file",
        action="append",
        default=[],
        help="JSON file(s) of non-AWS cluster-node discovery responses (repeatable)",
    )
    parser.add_argument("--out", default="", help="output assets.txt path; also writes <out-stem>.json")


def _configure_discover(parser):
    """Perimeter discovery is fully configured by org.yaml and accepts no ad-hoc source files."""


def _configure_external_view(parser):
    parser.add_argument(
        "--names-file",
        dest="names_file",
        action="append",
        default=[],
        help="candidate hostname file(s) to evaluate (repeatable); defaults to the recon dir's "
        "subfinder-subs.txt / assets.txt / seed-domains.txt",
    )
    parser.add_argument("--workers", type=int, default=25, help="concurrent DoH / InternetDB lookups")
    parser.add_argument("--out", default="", help="output path (default: <recon-dir>/external-view.json)")


def _configure_reachable(parser):
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--nodes", type=int, default=10, help="how many worldwide checking nodes to ask")
    parser.add_argument(
        "--min-nodes",
        dest="min_nodes",
        type=int,
        default=2,
        help="independent nodes that must connect before the port counts as externally reachable; "
        "a single node is not proof",
    )
    parser.add_argument(
        "--control-port",
        dest="control_port",
        type=int,
        default=1,
        help="a port that must be closed on the target; nodes that also 'connect' to it are "
        "answering from a promiscuous upstream and are discarded",
    )
    parser.add_argument("--timeout", type=int, default=60, help="seconds to wait for nodes to report")
    parser.add_argument("--poll-interval", dest="poll_interval", type=int, default=5)
    parser.add_argument("--json", dest="json_out", action="store_true", help="emit the full per-node result as JSON")


def _configure_select(parser):
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="endpoints to test this run; default from the target's network_scope.default_limit",
    )
    parser.add_argument(
        "--external-view",
        dest="external_view",
        default="",
        help="external-view.json path (default: <recon-dir>/external-view.json)",
    )
    parser.add_argument("--out", default="", help="scoped assets.json path (default: <recon-dir>/assets-scoped.json)")


def _configure_view(parser):
    parser.add_argument("--host", default="", help="the endpoint name, or an alias collapsed onto it")
    parser.add_argument(
        "--schema",
        action="store_true",
        help="print what an endpoint record's fields are, instead of one record",
    )


def cmd_perimeter_view(a, context=None):
    """One endpoint's external-view record, by name or by any alias collapsed onto it.

    The file holds every discovered endpoint, so reading it to classify one host loads the whole estate;
    an agent that greps it instead is guessing at field names it has no other source for. What each field
    means is stated in this scenario's contract, beside the step that reads it.
    """
    if getattr(a, "schema", False):
        print(json.dumps(models_mod.PerimeterEndpoint.model_json_schema(), indent=2))
        return
    if not a.host:
        print("perimeter-view: pass --host, or --schema for what the fields mean", file=sys.stderr)
        return 3
    view_path = assets_mod.external_view_file(context.operator_workspace_dir)
    if not os.path.exists(view_path):
        # Distinguished from "no such endpoint": the explicit-scope branch skips discovery, so a run can
        # legitimately have no view, and reading that as "not externally reachable" would be a claim.
        print(
            f"perimeter-view: no external view at {view_path} — run `dast perimeter-external-view` first",
            file=sys.stderr,
        )
        return 3
    view = kernel_mod.jload(view_path, {}) or {}
    wanted = (a.host or "").strip().lower()
    matches = [
        endpoint
        for endpoint in view.get("endpoints") or []
        if isinstance(endpoint, dict)
        and (
            str(endpoint.get("name") or "").lower() == wanted
            or wanted in {str(alias).lower() for alias in endpoint.get("aliases") or []}
        )
    ]
    if not matches:
        print(f"perimeter-view: {a.host!r} is not an endpoint of the current external view", file=sys.stderr)
        return 3
    if len(matches) > 1:
        print(
            f"perimeter-view: {a.host!r} names one endpoint and is an alias of another — ask by canonical "
            f"name: " + ", ".join(str(endpoint.get("name")) for endpoint in matches),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(matches[0], indent=2))


SUBCOMMANDS = (
    ScenarioSubcommand(name="perimeter-assets", configure=_configure_assets, run=cmd_perimeter_assets),
    # The three that carry a milestone are this scenario's long ones: together they occupy the run's
    # first half-hour, before anything the shared core publishes.
    ScenarioSubcommand(
        name="perimeter-discover",
        configure=_configure_discover,
        run=cmd_perimeter_discover,
        milestone="asset discovery running",
    ),
    ScenarioSubcommand(
        name="perimeter-external-view",
        configure=_configure_external_view,
        run=cmd_perimeter_external_view,
        milestone="external exposure being measured",
    ),
    ScenarioSubcommand(name="perimeter-reachable", configure=_configure_reachable, run=cmd_perimeter_reachable),
    ScenarioSubcommand(name="perimeter-view", configure=_configure_view, run=cmd_perimeter_view),
    ScenarioSubcommand(
        name="perimeter-select", configure=_configure_select, run=cmd_perimeter_select, milestone="run slice selected"
    ),
)
