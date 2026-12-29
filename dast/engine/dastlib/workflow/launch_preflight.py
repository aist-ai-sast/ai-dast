"""What a run states at its start about the accesses, accounts and callback channel it has."""

from __future__ import annotations

from dastlib import (
    oob as oob_mod,
    org_config as org_config_mod,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    plan_models as plan_models_mod,
)
from dastlib.domain.launch_models import LaunchAuthentication
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import EventLevel, WorkflowOperation
from dastlib.run import (
    access_preflight as access_preflight_mod,
)
from dastlib.workflow import (
    run_operations,
)


def record_declared_accesses(runtime, store, run_id):
    """State each declared external access at the start of the run, working or not.

    Not a gate: an unavailable access costs the sources that need it, and which sources those are is
    the scenario's own affair — the gate for one is raised by the work that needs it. What this owes
    the operator is the fact, before a smaller pool can be mistaken for the whole estate.

    A preflight that itself fails is recorded and does not stop the run: it proves nothing about the
    accesses, and a run refused by its own diagnostic tests nothing at all.
    """
    try:
        accesses = run_operations.run_operator(
            store,
            run_id,
            RunPhase.SPEC,
            "declared access preflight",
            lambda: access_preflight_mod.check(runtime.settings.org),
        )
    except Exception as error:  # noqa: BLE001 - recorded below; a diagnostic may not end a run
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            f"declared access preflight did not complete: {type(error).__name__}: {error}",
            level=EventLevel.WARN,
        )
        return
    unavailable = [access.name for access in accesses or () if not access.ok]
    if unavailable:
        # The fact, not a consequence: which of this run's sources need a given access is the scenario's
        # to know, and a run needing none of them is not degraded by one being down.
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            "declared access unavailable: "
            + ", ".join(unavailable)
            + " — any source of this run that needs one contributes nothing",
            level=EventLevel.WARN,
        )


def record_unprovisionable_accounts(store, run_id, auth: LaunchAuthentication):
    """State at run start, while a person can still act, which declared accounts have no credential.

    Those this run cannot provision (admin-managed, 2FA, an SSO cookie the operator captures) leave their
    checks inconclusive, and production's leave a re-test `not-tested`. Not a gate: the run proceeds.
    """
    for absent, what, settles in (
        (auth.unprovisionable_account_refs, "accounts the run will not provision (operator-supplied, key absent)",
         "authenticated checks needing one settle inconclusive"),
        (auth.absent_production_account_refs, "production accounts without a stored credential",
         "add one before Phase 7b, or a finding whose production re-test needs it is recorded not-tested"),
    ):
        refs = [ref for ref in absent if ref.strip()]
        if refs:
            run_operations.record_event(
                store, run_id, WorkflowOperation.STAGE_DEGRADED, f"{what}: {', '.join(refs)} — {settles}",
                level=EventLevel.WARN)


def probe_callback_channel(runtime, store, run_id):
    """Answer once, at the start, whether a callback channel can be registered from this host.

    A probe, not the working channel: each check job registers its own at packet build, because a channel
    shared between concurrent job sessions loses interactions to whichever poll truncates last. What this
    owes the operator is the fact — recorded before a run's blind checks all report nothing arrived and the
    reason has to be reconstructed afterwards.

    Not a gate: a run whose work is all direct-response tests is not degraded by having no channel. A probe
    that itself fails is recorded and does not stop the run, for the reason the access preflight beside it
    states.

    Idempotent, so the Phase-0 gates a bootstrap re-enters do not re-register it.
    """
    org = org_config_mod.load_org_config(runtime.layout.project_root)

    def probe():
        try:
            token = org_config_mod.oob_token(org)
        except org_config_mod.CredentialsUnavailable as error:
            # Recorded as the run's channel, so the plan and every job read one answer.
            return oob_mod.record_unavailable(
                oob_mod.ChannelAddress(runtime.layout.runs_dir, run_id, oob_mod.PROBE_JOB_ID),
                f"the server's token cannot be read: {error}")
        return oob_mod.probe(
            runtime.layout.runs_dir,
            run_id,
            server=org_config_mod.oob_server(org),
            token=token,
            redactor=secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path),
        )

    try:
        channel = run_operations.run_operator(
            store,
            run_id,
            RunPhase.SPEC,
            "out-of-band callback channel",
            probe,
        )
    except Exception as error:  # noqa: BLE001 - recorded below; a diagnostic may not end a run
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            f"the callback channel could not be probed: {type(error).__name__}: {error}",
            level=EventLevel.WARN,
        )
        return
    if channel is not None and channel.usable:
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_PROGRESS,
            f"Callback channel reachable: {channel.domain.split('.', 1)[-1]}",
            level=EventLevel.INFO,
        )
        return
    run_operations.record_event(
        store,
        run_id,
        WorkflowOperation.STAGE_DEGRADED,
        "no out-of-band callback channel: "
        + (channel.detail if channel is not None else "the operator returned nothing")
        + f" — a blind check settles `{plan_models_mod.PlanRowStatus.CANNOT_PERFORM}` rather than reading a"
        " missing callback as safe",
        level=EventLevel.WARN,
    )
