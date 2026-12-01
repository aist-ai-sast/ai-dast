"""Network-scenario asset collection and discovery commands."""

from __future__ import annotations

import json
import os
import shutil
import types

from dastlib import kernel as kernel_mod
from dastlib.run import snapshot_aws as snapshot_aws_mod
from dastlib.scenarios.base import GateRequest, gate_named
from dastlib.scenarios.network import (
    assets as assets_mod,
    discovery_confluence as confluence_mod,
    discovery_tools as tools_mod,
)
from dastlib.scenarios.network.discovery_models import SourceOutcome, SourceRecord, SourceUse


def cmd_perimeter_assets(a, context):
    """Deterministically assemble a normalized asset list (domains + IPs) from collected inputs.

    The live collection command writes raw domain lists / cluster-node JSON; this assembly stage
    normalizes, de-duplicates, classifies, and merges them (plus org.yaml `perimeter.static_domains`)
    into assets.txt for the recon network branch to scan. Missing/unreadable inputs degrade to a
    logged skip, never a crash."""
    domain_lists = []
    for path in a.domains_file or []:
        try:
            with open(path, encoding="utf-8") as domains_fh:
                domain_lists.append(domains_fh.read().splitlines())
        except OSError as err:
            print(f"perimeter-assets: cannot read domains file {path}: {err}")
    domain_lists.append(assets_mod.perimeter_config(context.org).get("static_domains") or [])
    cluster_hosts = []
    for path in a.cluster_file or []:
        try:
            with open(path, encoding="utf-8") as cluster_fh:
                cluster_hosts.extend(assets_mod.parse_cluster_nodes(json.load(cluster_fh)))
        except (OSError, ValueError) as err:
            print(f"perimeter-assets: cannot parse cluster file {path}: {err}")
    merged = assets_mod.merge_assets(*domain_lists, cluster_hosts)
    out_path = a.out or os.path.join(context.operator_workspace_dir, "perimeter", "assets.txt")
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as out_fh:
        out_fh.write("\n".join(merged["all"]) + ("\n" if merged["all"] else ""))
    json_path = os.path.splitext(out_path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as json_fh:
        json.dump(merged, json_fh, indent=2)
    print(
        f"perimeter assets: {len(merged['all'])} total "
        f"({len(merged['domains'])} domains, {len(merged['ips'])} ips) -> {out_path}"
    )
    return out_path


SOURCES_FILENAME = "sources.json"


class _SourceRecord:
    """What each asset source contributed, or why it contributed nothing.

    A source that is unavailable is skipped rather than fatal, which is what lets a partial discovery
    still produce a list; recorded here, the reduced coverage travels with the slice cut from it.

    This is also the ONE place a source's outcome is written for the operator: every entry prints as it
    is recorded, and the stage runner turns that line into a durable run event. A source that announces
    itself with a print of its own is free to say something the record does not, and a source that only
    records reaches no operator at all.
    """

    #: The line prefix every source outcome carries, which is this command's own name.
    _PREFIX = "perimeter-discover"

    def __init__(self):
        self.entries = []

    def starting(self, source, detail=""):
        """Announce a source before it runs, so a step that takes tens of minutes is visible while it does."""
        print(f"{self._PREFIX}: {source}: starting" + (f" — {detail}" if detail else ""))

    def used(self, source, detail):
        self._record(source, SourceUse.USED, detail)

    def skipped(self, source, detail):
        self._record(source, SourceUse.SKIPPED, detail)

    def _record(self, source, status, detail):
        self.entries.append(SourceOutcome(source=source, status=status, detail=detail))
        print(f"{self._PREFIX}: {source}: {status}" + (f" — {detail}" if detail else ""))

    @property
    def skipped_sources(self):
        return [entry.source for entry in self.entries if entry.status == SourceUse.SKIPPED]

    @property
    def skipped_reasons(self):
        """Each skipped source as `name (why)`, which is what a reader needs to act on it."""
        return SourceRecord(sources=self.entries, skipped=self.skipped_sources).skipped_reasons()


def skipped_reasons_of(record):
    """`name (why)` for every skipped source in a stored discovery record.

    Read from the stored record so the run that CUT a slice describes the pool's gaps the same way the
    run that BUILT it did: a name alone says a source was missing, never what a person has to fix.
    """
    return SourceRecord.model_validate(record or {}).skipped_reasons()


def cmd_perimeter_discover(a, context):
    """Collapse the perimeter scenario's deterministic Phase-0 asset-discovery pipeline
    (Confluence -> Route53 -> subfinder -> dnsx -> cluster-endpoint curl -> perimeter-assets) into one call.
    Each source
    degrades gracefully: a missing tool or unreachable endpoint is logged and skipped, never
    fatal, so a partial discovery still produces the best asset list it can."""
    cfg = assets_mod.perimeter_config(context.org)
    recon_dir = assets_mod.recon_dir(context.operator_workspace_dir)
    os.makedirs(recon_dir, exist_ok=True)

    sources = _SourceRecord()
    seed_domains = []

    route53_profile = cfg.get("route53_profile")
    if route53_profile:
        sources.starting("route53", f"profile {route53_profile}")
        inventory = snapshot_aws_mod.AWSInventory(route53_profile)
        zones = inventory.query("route53", "list-hosted-zones", projection="HostedZones[].Name")
        if isinstance(zones, list):
            seed_domains.extend(str(zone or "") for zone in zones)
            sources.used("route53", f"{len(zones)} hosted zone(s) from profile {route53_profile}")
        else:
            detail = inventory.last_failure or "the AWS CLI answered with no hosted-zone listing"
            # In a workflow run Route53 is a declared conditional gate, not an invisible best-effort
            # omission. A standalone collector has no run ledger and only records the partial source.
            context_run_id = str(getattr(context, "run_id", "") or "")
            context_runs_dir = str(getattr(context, "runs_dir", "") or "")
            if context_run_id and context_runs_dir:
                # Imported here: the scenario module imports this one to register its commands.
                from dastlib.scenarios.network import scenario as network_scenario_mod

                gate = gate_named(
                    network_scenario_mod.gates(), "route53-asset-source-login", network_scenario_mod.scenario_type,
                )
                settled = context.runtime_services().answered_gates(
                    context_runs_dir,
                    context_run_id,
                )
                if gate.name not in settled:
                    raise GateRequest(
                        gate.name,
                        detail=f"Route53 asset source for profile {route53_profile} failed: {detail}",
                    )
            sources.skipped("route53", f"list-hosted-zones failed: {detail}")
    else:
        sources.skipped("route53", "no route53_profile is configured")

    seed_domains.extend(confluence_mod.collect_domains(context.org, cfg, recon_dir, sources))

    seed_domains_path = os.path.join(recon_dir, "seed-domains.txt")
    with open(seed_domains_path, "w", encoding="utf-8") as seed_fh:
        seed_fh.write("\n".join(seed_domains) + ("\n" if seed_domains else ""))

    subs_path = os.path.join(recon_dir, "subfinder-subs.txt")
    sources.starting("subfinder", f"{len(set(seed_domains))} seed domain(s)")
    subs, subs_detail = tools_mod.enumerate_subdomains(seed_domains, recon_dir, cfg)
    # Judged on what came back, not on whether the binary exists: an installed tool that times out or
    # fails leaves the pool just as short as a missing one, and a record saying it was used would
    # attest that the pool was not reduced.
    if subs:
        sources.used("subfinder", subs_detail)
    else:
        sources.skipped("subfinder", subs_detail)
    # Written on every run, the empty result included: this file is what the resolution step below
    # reads, so a leftover from an older run would present names nobody enumerated as this run's
    # surface — while the record above says the source was skipped.
    with open(subs_path, "w", encoding="utf-8") as subs_fh:
        subs_fh.write("\n".join(sorted(subs)) + ("\n" if subs else ""))

    resolved_subs_path = os.path.join(recon_dir, "resolved-subs.txt")
    domain_and_sub_files = [path for path in (seed_domains_path, subs_path) if os.path.exists(path)]
    sources.starting("dnsx")
    if domain_and_sub_files and shutil.which("dnsx"):
        lines = []
        for path in domain_and_sub_files:
            with open(path, encoding="utf-8") as fh:
                lines.extend(fh.read().splitlines())
        # Resolution costs what the name list is long, so it streams into the artifact the assembly
        # step reads: a resolver cut loose mid-list leaves the names it did resolve behind.
        tools_mod.stream_external_tool(
            ["dnsx", "-silent"], resolved_subs_path, stdin_text="\n".join(lines) + "\n"
        )
        with open(resolved_subs_path, encoding="utf-8") as resolved_fh:
            resolved = resolved_fh.read()
        if resolved.strip():
            sources.used("dnsx", f"{len(resolved.split())} name(s) resolved before assembly")
        else:
            # The pool then collapses to whatever the static seeds carry, which is the case a record
            # of "used" would hide.
            sources.skipped("dnsx", "the resolver returned nothing, so the pool is unresolved names")
    else:
        # dnsx unavailable — fall back to the raw (unresolved) domain/sub list so the pipeline
        # still produces something for perimeter-assets to work with, rather than nothing.
        with open(resolved_subs_path, "w", encoding="utf-8") as resolved_fh:
            for path in domain_and_sub_files:
                with open(path, encoding="utf-8") as fh:
                    resolved_fh.write(fh.read())
        sources.skipped(
            "dnsx",
            (
                "the tool is not installed, so the pool is unresolved names"
                if domain_and_sub_files
                else "no seed or subdomain names reached it, so the pool carries only the static seeds"
            ),
        )

    cluster_files = []
    for index, endpoint in enumerate(cfg.get("cluster_endpoints") or [], 1):
        sources.starting(f"cluster-endpoint-{index}", endpoint)
        result = tools_mod.run_external_tool(["curl", "-sf", "--max-time", "30", endpoint])
        if result is not None and result.returncode == 0 and result.stdout.strip():
            cluster_path = os.path.join(recon_dir, f"cluster-{index}.json")
            with open(cluster_path, "w", encoding="utf-8") as cluster_fh:
                cluster_fh.write(result.stdout)
            cluster_files.append(cluster_path)
            sources.used(f"cluster-endpoint-{index}", "endpoint answered")
        else:
            sources.skipped(f"cluster-endpoint-{index}", f"{endpoint} was unreachable")

    source_record = SourceRecord(sources=sources.entries, skipped=sources.skipped_sources)
    kernel_mod.jdump(
        os.path.join(recon_dir, SOURCES_FILENAME),
        source_record.model_dump(mode="json"),
    )
    if sources.skipped_sources:
        print(f"perimeter-discover: pool built WITHOUT {', '.join(sources.skipped_reasons)}")

    assemble_args = types.SimpleNamespace(
        domains_file=[resolved_subs_path] if os.path.exists(resolved_subs_path) else [],
        cluster_file=cluster_files,
        # The flat list beside the pool JSON `assets.pool_file` addresses: `cmd_perimeter_assets` derives
        # the JSON name from this one, so naming the JSON's own directory here is what keeps the file the
        # reader opens and the file this writes in one place.
        out=os.path.splitext(assets_mod.pool_file(context.operator_workspace_dir))[0] + ".txt",
    )
    # Discovery ends by assembling what it found, which is the assets command's own job — and it needs the
    # same two values, so they are threaded rather than resolved a second time.
    return cmd_perimeter_assets(assemble_args, context)
