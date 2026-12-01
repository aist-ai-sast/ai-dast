"""Arming a run: the run folder, what the target looked like at that moment, and the run's first artifacts.

Everything a later phase compares against is written here — the spec the run was armed with, the runtime
context, the resolved target, the first plan and state. What a caller must supply, and why none of it is
resolved in this module, is the package docstring's.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
from typing import Any, NamedTuple

from dastlib import (
    current_run as current_run_mod,
    kernel as kernel_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    host_scope as host_scope_mod,
    resolved_target_models as resolved_target_models_mod,
    stand_models as stand_models_mod,
    target_context_models as target_context_models_mod,
)
from dastlib.domain.plan_models import RunType
from dastlib.registry import targets as targets_mod
from dastlib.registry.spec_models import AwsDiscovery, EnvironmentTier
from dastlib.run import (
    lifecycle as lifecycle_mod,
    plan_state as plan_state_mod,
    snapshot_aws as snapshot_aws_mod,
    snapshot_http as snapshot_http_mod,
    snapshot_sources as snapshot_sources_mod,
)
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow.store_persistence import ensure_empty_ledger

analysis_source_rows = snapshot_sources_mod.analysis_source_rows
analysis_source_pin = snapshot_sources_mod.analysis_source_pin
repair_mirror_head = snapshot_sources_mod.repair_mirror_head
assert_synced = snapshot_sources_mod.assert_synced
snapshot_source_heads = snapshot_sources_mod.snapshot_source_heads
host_label = snapshot_http_mod.host_label
host_probe_url = snapshot_http_mod.host_probe_url
security_headers_from_response = snapshot_http_mod.security_headers_from_response
snapshot_mitigation_headers = snapshot_http_mod.snapshot_mitigation_headers
openapi_paths_from_body = snapshot_http_mod.openapi_paths_from_body
snapshot_endpoint_inventory = snapshot_http_mod.snapshot_endpoint_inventory


class AwsSessionUnavailable(RuntimeError):
    """The configured AWS profile cannot currently answer even its identity."""


def _write_json(path, payload):
    """Serialize a JSON artifact atomically."""
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as output_file:
        json.dump(payload, output_file, indent=2, default=str)
    os.replace(temporary, path)


_RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_run_id(run_id):
    """Return the canonical plain run id accepted by every engine-owned run folder."""
    candidate = str(run_id or "").strip()
    if not _RUN_ID_PATTERN.fullmatch(candidate):
        raise ValueError(f"run id {candidate!r} is not a plain run id")
    return candidate


def resolve_run_id(explicit_run_id, *, stand, run_type, target_name):
    """The id this run is recorded under — the single place a run id comes from.

    A caller that already identifies the run passes it in, so the two sides name ONE run: a
    gateway-triggered scan is launched with the gateway's run id, and its artifacts (context in,
    report out) then live in the directory that side reads and writes. Deriving a second id here made
    the results land where the runner never looked, and a successful scan came back as a failed run.

    Rejects anything that is not a plain id — the value becomes a directory name, so a path separator
    or a traversal segment must never reach the filesystem.
    """
    explicit_run_id = (explicit_run_id or "").strip()
    if not explicit_run_id:
        return f"{kernel_mod.today()}_{stand}_{run_type}" + (f"_{target_name}" if target_name else "")
    try:
        return validate_run_id(explicit_run_id)
    except ValueError as error:
        print(f"snapshot REFUSED: --run-id {explicit_run_id!r} is not a plain run id")
        raise SystemExit(2) from error


def decide_run_type(explicit_type, *, history_db):
    """Choose deep vs light based on explicit override or quarter history."""
    if explicit_type in set(RunType):
        return RunType(explicit_type), "override"

    today_value = datetime.date.today()
    current_quarter = kernel_mod.quarter(today_value)
    if history_db.exists():
        db_connection = history_db.connect()
        try:
            deep_run_rows = db_connection.execute(
                "SELECT run_date FROM runs WHERE run_type=?", (RunType.DEEP.value,)
            ).fetchall()
        finally:
            db_connection.close()

        for (run_date_text,) in deep_run_rows:
            try:
                prior_run_date = datetime.date.fromisoformat(run_date_text[:10])
            except Exception:
                continue
            if prior_run_date.year == today_value.year and kernel_mod.quarter(prior_run_date) == current_quarter:
                return RunType.LIGHT, "quarter-deep-exists"

    return RunType.DEEP, "quarter-deep"


def aws_context_for_target(
    stand: str, aws_discovery: AwsDiscovery, environment_config: EnvironmentTier, *, guard=None,
) -> tuple[str, target_context_models_mod.AwsDeploymentContext]:
    aws_profile = environment_config.aws_profile or ""
    discovery_regions = aws_discovery.regions or [""]
    if not aws_profile:
        return aws_profile, target_context_models_mod.AwsDeploymentContext()

    inventory = snapshot_aws_mod.AWSInventory(aws_profile, guard=guard)
    account_id = inventory.account_id()
    cluster_name, discovered_region = inventory.cluster_for_stand(
        stand,
        discovery_regions,
        aws_discovery.cluster_glob or "",
    )
    region_name = discovered_region or discovery_regions[0]
    image_repository = aws_discovery.image_repo or ""
    repository_image = (
        inventory.repository_image(image_repository, region_name)
        if image_repository else target_context_models_mod.AwsRepositoryImageContext()
    )
    services = inventory.services(cluster_name, region_name) if cluster_name else []
    images = inventory.service_images(services, region_name)
    running = inventory.running_images(cluster_name, services, region_name)
    version, started_at = snapshot_aws_mod.observed_version(running, aws_discovery.version_service or "")
    return aws_profile, target_context_models_mod.AwsDeploymentContext(
        account=account_id,
        cluster=cluster_name,
        region=region_name,
        repository_image=repository_image,
        images=images,
        running_images=running,
        version=version,
        started_at=started_at,
        limitations=inventory.limitations,
    )


def describe_aws_stands(spec, stands):
    """Operator menu metadata for every declared stand, without choosing one for the operator."""
    environments = spec.environments or {}
    tier = next(
        (
            name
            for name, block in environments.items()
            if isinstance(block, dict) and list(block.get("stands") or ()) == list(stands)
        ),
        str(environments.get("default_tier") or ""),
    )
    block = EnvironmentTier.model_validate(environments.get(tier) or {})
    discovery = AwsDiscovery.model_validate(environments.get("aws_discovery") or {})
    aws_profile = block.aws_profile or ""
    if aws_profile and not snapshot_aws_mod.discover_aws_account_id(aws_profile):
        raise AwsSessionUnavailable(f"AWS profile {aws_profile!r} has no live session for stand discovery")
    rows = []
    for stand in stands:
        _profile, aws = aws_context_for_target(stand, discovery, block)
        rows.append(stand_models_mod.StandOption.of(stand, version=aws.version, deployed_at=aws.started_at))
    dated = [row for row in rows if row.deployed_at != stand_models_mod.UNMEASURED]
    if not dated:
        return rows
    newest = max(dated, key=lambda row: row.deployed_at)
    return [row.model_copy(update={"suggested": True}) if row is newest else row for row in rows]


def capture_target_context(
    target_name,
    stand,
    *,
    load_spec,
    project_root,
    repos,
    tier_override="",
    target_scope="",
    rules_override="",
):
    """Build analysis-time runtime context for the target."""
    target_spec = load_spec(target_name)
    if not target_spec:
        return {}
    declared_target, resolved_environment = targets_mod.resolved_target_and_environment_from_spec(
        target_spec,
        run_id="",
        stand=stand,
        generated_at="",
        scenario_type=scenarios_registry_mod.scenario_type_for(target_spec.to_dict()),
        tier=tier_override,
        target_scope=target_scope,
        env_rules=rules_override,
    )
    return _target_context_from_resolved(
        target_spec,
        declared_target,
        resolved_environment,
        project_root=project_root,
        repos=repos,
    )


def _target_context_from_resolved(target_spec, declared_target, resolved_environment, *, project_root, repos):
    """Project runtime-only observations around one already resolved declared target."""
    environment_map = target_spec.environments or {}
    environment_config = EnvironmentTier.model_validate(resolved_environment.block)
    aws_discovery = AwsDiscovery.model_validate(environment_map.get("aws_discovery") or {})
    aws_profile, aws_context = aws_context_for_target(
        declared_target.stand,
        aws_discovery,
        environment_config,
    )

    runtime_context = target_context_models_mod.TargetRuntimeContext(
        name=declared_target.target_name,
        component_type=declared_target.component_type,
        description=declared_target.description,
        product_family=declared_target.product_family,
        environment=target_context_models_mod.RuntimeEnvironmentContext(
            tier=declared_target.tier,
            stand=declared_target.stand,
            host=declared_target.target_host,
            rules=declared_target.env_rules,
            aws_profile=aws_profile,
        ),
        aws=aws_context,
        sources=analysis_source_rows(target_spec, project_root=project_root, repos=repos),
        source_pin=analysis_source_pin(target_spec, project_root=project_root, repos=repos),
        # The domain model owns malformed-row filtering.
        depends_on=[
            target_context_models_mod.DependencyReference.model_validate(row)
            for row in declared_target.depends_on
        ],
    )
    return runtime_context.model_dump(by_alias=True, exclude_unset=True)


def ensure_snapshot_findings_file(snapshot_dir, findings_path=""):
    findings_json_path = os.path.join(snapshot_dir, "findings.json")
    if findings_path and os.path.exists(findings_path):
        shutil.copy(findings_path, findings_json_path)
    elif not os.path.exists(findings_json_path):
        _write_json(findings_json_path, [])


def snapshot_baseline_meta(run_id, stand, run_type, type_basis, connection, source_heads, target="", note=""):
    return {
        "run_id": run_id,
        "run_date": kernel_mod.today(),
        "stand": stand,
        "run_type": run_type,
        "type_basis": type_basis,
        "connection": connection,
        "created_at": kernel_mod.now_iso(),
        "source_heads": source_heads,
        "target": target,
        "note": note or "",
    }


class ArmedTarget(NamedTuple):
    """What a run arms with: the spec, the target it resolves to, and the environment behind it.

    `error` carries a resolution this engine could not complete rather than raising it, because arming
    still owes a run folder — a spec problem is reported on the artifacts it costs, not by losing the run.
    """

    spec: Any = None
    resolved: Any = None
    environment: Any = None
    error: Any = None


def resolve_arming(target_name, run_id, stand, run_type, *, load_spec, hosts="", tier="", env_rules=""):
    """Resolve the target this run arms with, and rule the operator's scope against it.

    Asked before the run folder is written, because the scope ruling is a refusal: taken afterwards it
    leaves a half-armed folder under a run id the next invocation re-derives, and a plan whose every
    row targets the declared host the scope never named.

    The spec load is deliberately not wrapped: a capture that failed silently would leave `dast audit`
    unable to tell "this run predates the drift gate" from "the capture errored", and print SPEC-DRIFT OK
    for a gate that never ran.
    """
    armed_spec = load_spec(target_name) if target_name else None
    if armed_spec is None:
        return ArmedTarget(resolved=resolved_target_models_mod.ResolvedTarget())
    try:
        resolved, environment = targets_mod.resolved_target_and_environment_from_spec(
            armed_spec,
            run_id=run_id,
            stand=stand,
            generated_at=kernel_mod.now_iso(),
            scenario_type=scenarios_registry_mod.scenario_type_for(armed_spec.to_dict()),
            run_type=run_type,
            tier=tier or "",
            target_scope=hosts or "",
            env_rules=env_rules or "",
        )
    except host_scope_mod.ScopeNamesNoSingleHost as refusal:
        print(f"snapshot REFUSED: {refusal}")
        raise SystemExit(2) from refusal
    except Exception as error:
        return ArmedTarget(
            spec=armed_spec, resolved=resolved_target_models_mod.ResolvedTarget(), error=error
        )
    return ArmedTarget(armed_spec, resolved, environment)


def initialize_target_snapshot_artifacts(
    run_id,
    snapshot_dir,
    target_name,
    run_type,
    *,
    layout,
    repos,
    armed,
):
    runs_dir = layout.runs_dir
    # The redactor because the ledger this mints is written redacted, like every other write of it.
    ensure_empty_ledger(
        runs_dir,
        run_id,
        redactor=secret_scrub_mod.project_redactor(layout.project_root, layout.database_path),
        now=kernel_mod.now_utc_z,
    )

    # The spec exactly as this run was armed with it: what the run was actually configured by, since
    # the other artifacts are projections of it. `dast audit` measures authority drift against the
    # launch freeze rather than against this, because arming re-reads the live registry and would bake
    # a Phase-1 write into the baseline; for a run armed by hand, with no launch freeze, this is the
    # only baseline the audit has.
    armed_spec = armed.spec
    if armed_spec is not None:
        _write_json(os.path.join(snapshot_dir, "target-spec.armed.json"), armed_spec.to_dict())

    resolved_target = armed.resolved
    if armed.error is not None:
        print(f"  (target-context capture skipped: {armed.error})")
        print(f"  (run orchestration artifact init skipped: {armed.error})")
        return

    try:
        target_context = (
            _target_context_from_resolved(
                armed_spec,
                resolved_target,
                armed.environment,
                project_root=layout.instance_root,
                repos=repos,
            )
            if armed_spec is not None
            else {}
        )
        _write_json(run_folder.target_context_file(runs_dir, run_id), target_context)
    except Exception as error:
        print(f"  (target-context capture skipped: {error})")

    try:
        resolved_target_payload = resolved_target.model_dump(by_alias=True, exclude_unset=True)
        with lifecycle_mod.transaction(runs_dir, run_id):
            lifecycle_mod.atomic_store(run_folder.resolved_target_file(runs_dir, run_id), resolved_target_payload)
            lifecycle_mod.atomic_store(
                run_folder.check_plan_file(runs_dir, run_id),
                plan_state_mod.initial_check_plan(
                    run_id,
                    target=target_name,
                    run_type=run_type,
                    tier=resolved_target.tier,
                    target_host=resolved_target.target_host,
                    env_rules=resolved_target.env_rules,
                ),
            )
            lifecycle_mod.atomic_store(
                run_folder.run_state_file(runs_dir, run_id),
                plan_state_mod.initialise_run_state(runs_dir, run_id, target=target_name),
            )
    except Exception as error:
        print(f"  (run orchestration artifact init skipped: {error})")


def cmd_snapshot(args, *, settings, history_db, load_spec, load_valid_spec):
    layout = settings.layout
    run_type, run_type_basis = decide_run_type(args.type, history_db=history_db)
    target_name = getattr(args, "target", "") or ""
    if target_name:
        # Arming a run is the moment to refuse an invalid spec: everything after this point — the
        # stand, the credentials, the checks, the whitebox tracing — is read from it, and a spec that
        # silently degrades into defaults makes whoever meets the consequence diagnose it backwards.
        # Read-only paths (reports, triage board) keep loading specs without this gate.
        try:
            load_valid_spec(target_name)
        except targets_mod.TargetSpecInvalid as error:
            print(f"snapshot REFUSED: {error}")
            print("  fix the spec (or run `dast targets validate " + target_name + "`) and arm the run again.")
            raise SystemExit(2) from error
    run_id = resolve_run_id(getattr(args, "run_id", ""), stand=args.stand, run_type=run_type, target_name=target_name)

    # Resolved before the first write: this is where the operator's scope is ruled against the target,
    # and a refusal taken after the snapshot files exist leaves a half-armed folder behind. It also
    # loads the spec up front, so repo paths and schema URLs come from target.yaml and the spec's
    # `repos:` map is merged into the resolver before any repo scan.
    armed = resolve_arming(
        target_name,
        run_id,
        args.stand,
        run_type,
        load_spec=load_spec,
        hosts=args.hosts or "",
        tier=getattr(args, "tier", "") or "",
        env_rules=getattr(args, "env_rules", "") or "",
    )
    target_spec = armed.spec

    snapshot_dir = run_folder.snapshot_dir(layout.runs_dir, run_id)
    os.makedirs(snapshot_dir, exist_ok=True)

    source_heads = snapshot_source_heads(target_spec, project_root=layout.instance_root, repos=settings.repos)
    _write_json(run_folder.source_heads_file(layout.runs_dir, run_id), source_heads)

    mitigation_headers = snapshot_mitigation_headers(host_scope_mod.named_hosts(args.hosts))
    _write_json(os.path.join(snapshot_dir, "headers.json"), mitigation_headers)

    endpoint_inventory = snapshot_endpoint_inventory(args.stand, target_spec, schema_urls=settings.schema_urls)
    _write_json(os.path.join(snapshot_dir, "endpoints.json"), endpoint_inventory)

    ensure_snapshot_findings_file(snapshot_dir, args.findings)
    baseline_meta = snapshot_baseline_meta(
        run_id,
        args.stand,
        run_type,
        run_type_basis,
        args.connection,
        source_heads,
        target=target_name,
        note=args.note or "",
    )
    _write_json(os.path.join(snapshot_dir, "baseline.json"), baseline_meta)

    if target_name:
        initialize_target_snapshot_artifacts(
            run_id,
            snapshot_dir,
            target_name,
            run_type,
            layout=layout,
            repos=settings.repos,
            armed=armed,
        )

    current_run_mod.write(layout.history_dir, run_id)
    print(f".current_run -> {run_id}  (activity hook will log here, for THIS session only)")
    return run_id
