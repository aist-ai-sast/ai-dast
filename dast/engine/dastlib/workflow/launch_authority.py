"""Seal and verify the authority a run was granted when it launched.

Two artifacts carry it, both in the agent-visible run tree and neither trusted for existing:
``work/launch.json`` holds the admitted Phase-0 decision, ``work/target-spec.json`` the target spec that
decision was made against. The engine keeps a canonical copy of each in its own history database, and
checks the artifact against that copy before answering anything from it.

Both are asked the same question at the same three moments — before Phase 1 prepares source, before the
snapshot is armed, and at the audit that decides whether the run may be delivered. Each question has one
owner here, so a fourth caller cannot answer it a fourth way, and cannot pick a baseline of its own.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from enum import StrEnum

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.launch_models import WorkflowLaunch
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_bundles import BundleReference
from dastlib.scenarios import registry as scenarios_registry_mod


class DriftCheck(StrEnum):
    """Whether `spec_authority_drift` could compare the run's authorising spec facts at all."""

    COMPARED = "compared"
    NO_BASELINE = "no-baseline"
    UNUSABLE = "unusable"


class LaunchAuthorityDrift(ValueError):
    """The agent-visible launch no longer matches the Phase-0 decision."""


class SpecAuthorityDrift(ValueError):
    """A spec fact that authorises this run changed after the run was launched."""


def _projection(launch):
    """The complete launch after Phase 0, because every field is admitted authority or its provenance.

    Keeping a hand-picked subset let newly added fields silently escape the seal.  Nothing writes this
    artifact after ``phase_0_prepared`` becomes true, so the only stable rule is to seal the whole object.
    """
    return dict(launch)


def _encoded(launch):
    return json.dumps(_projection(launch), sort_keys=True, separators=(",", ":"))


def _database_path(runs_dir, database_path):
    return os.path.abspath(database_path or os.path.join(os.path.dirname(runs_dir), "history.db"))


def _connection(runs_dir, database_path):
    path = _database_path(runs_dir, database_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS workflow_launch_authority ("
        "run_id TEXT PRIMARY KEY, launch_json TEXT NOT NULL, recorded_at TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS workflow_spec_authority ("
        "run_id TEXT PRIMARY KEY, spec_digest TEXT NOT NULL, recorded_at TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS workflow_bundle_authority ("
        "run_id TEXT PRIMARY KEY, bundle_json TEXT NOT NULL)"
    )
    connection.commit()
    return connection


def _spec_digest(payload):
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def seal(runs_dir, run_id, launch, *, database_path=""):
    """Seal a fully prepared launch once; retries may only present the identical authority."""
    if not isinstance(launch, dict) or launch.get("phase_0_prepared") is not True:
        raise LaunchAuthorityDrift("Phase 0 authority cannot be sealed before preparation completes")
    expected = _encoded(launch)
    connection = _connection(runs_dir, database_path)
    try:
        row = connection.execute(
            "SELECT launch_json FROM workflow_launch_authority WHERE run_id=?", (run_id,)
        ).fetchone()
        if row is None:
            connection.execute(
                "INSERT INTO workflow_launch_authority(run_id, launch_json, recorded_at) VALUES (?, ?, ?)",
                (run_id, expected, kernel_mod.now_iso()),
            )
            connection.commit()
            return
        if not hmac.compare_digest(str(row[0]), expected):
            raise LaunchAuthorityDrift("launch authority differs from its engine-owned Phase 0 record")
    finally:
        connection.close()


def validate(runs_dir, run_id, *, database_path="") -> WorkflowLaunch:
    """Return the sealed launch, refusing absence, corruption, or authority drift.

    The seal is compared against the document's own bytes; what is returned is that document read
    through its model, so a reader takes fields rather than keys a rename would silently empty.
    """
    launch = kernel_mod.json_file_or_default(
        run_folder.workflow_launch_file(runs_dir, run_id), None)
    if not isinstance(launch, dict) or launch.get("phase_0_prepared") is not True:
        raise LaunchAuthorityDrift("run has no complete Phase 0 launch authority")
    connection = _connection(runs_dir, database_path)
    try:
        row = connection.execute(
            "SELECT launch_json FROM workflow_launch_authority WHERE run_id=?", (run_id,)
        ).fetchone()
    finally:
        connection.close()
    if row is None or not hmac.compare_digest(str(row[0]), _encoded(launch)):
        raise LaunchAuthorityDrift("launch authority changed after Phase 0 admission")
    return WorkflowLaunch.model_validate(launch)


def seal_spec(runs_dir, run_id, payload, *, database_path="", bundle: BundleReference | None = None):
    """Seal the launch spec freeze once, so the baseline three gates measure against cannot be edited.

    `work/target-spec.json` lives in the agent-visible run tree and is the only baseline those gates
    have. Without a digest outside that tree, an agent that edits the target registry and makes the
    matching edit to the freeze passes every one of them. The launch beside it has been sealed since
    Phase 0 for the same reason; this is that treatment for the other half.
    """
    digest = _spec_digest(payload)
    connection = _connection(runs_dir, database_path)
    try:
        row = connection.execute(
            "SELECT spec_digest FROM workflow_spec_authority WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            if bundle is not None:
                bundle.verify()
                connection.execute(
                    "INSERT INTO workflow_bundle_authority(run_id, bundle_json) VALUES (?, ?)",
                    (run_id, bundle.relative_to(runs_dir).model_dump_json()),
                )
            connection.execute(
                "INSERT INTO workflow_spec_authority(run_id, spec_digest, recorded_at) VALUES (?, ?, ?)",
                (run_id, digest, kernel_mod.now_iso()),
            )
            connection.commit()
            return
        if not hmac.compare_digest(str(row[0]), digest):
            raise SpecAuthorityDrift("launch spec freeze differs from its engine-owned record")
        existing_bundle = connection.execute(
            "SELECT bundle_json FROM workflow_bundle_authority WHERE run_id=?", (run_id,),
        ).fetchone()
        retained = (
            BundleReference.model_validate_json(existing_bundle[0]).resolved(runs_dir) if existing_bundle else None
        )
        if retained != bundle:
            raise SpecAuthorityDrift("launch target bundle differs from its engine-owned record")
    finally:
        connection.close()


def bundle_for_run(runs_dir, run_id, *, database_path="") -> BundleReference | None:
    """The engine-owned bundle reference; a run artifact cannot redirect it."""
    connection = _connection(runs_dir, database_path)
    try:
        row = connection.execute(
            "SELECT bundle_json FROM workflow_bundle_authority WHERE run_id=?", (run_id,)
        ).fetchone()
    finally:
        connection.close()
    return BundleReference.model_validate_json(row[0]).resolved(runs_dir) if row else None


def load_spec_for_run(runs_dir, run_id, target_name, *, load_spec, database_path=""):
    """Read the admitted bundle even after activation changes; legacy runs retain their drift gate."""
    bundle = bundle_for_run(runs_dir, run_id, database_path=database_path)
    if bundle is None or bundle.target != target_name:
        return load_spec(target_name)
    bundle.verify()
    return targets_mod.load_target_spec(os.path.dirname(bundle.directory), os.path.basename(bundle.directory))


def _sealed_spec_digest(runs_dir, run_id, database_path):
    connection = _connection(runs_dir, database_path)
    try:
        row = connection.execute(
            "SELECT spec_digest FROM workflow_spec_authority WHERE run_id=?", (run_id,)).fetchone()
    except sqlite3.Error:
        return ""
    finally:
        connection.close()
    return str(row[0]) if row else ""


def spec_authority_drift(runs_dir, run_id, target_name, *, load_spec, database_path=""):
    """Spec facts authorising this run that differ from the spec it was launched with.

    The single owner of that question: which baseline counts, how a missing one reads, and which facts
    are compared all live here, so the three callers differ only in what they do with the answer.

    The baseline is ``work/target-spec.json``, frozen when the run was launched, and checked against its
    seal before it is believed. The Phase-2 arming copy is not a baseline: arming re-reads the live
    registry, so a Phase-1 write is already in it and it cannot measure that write. A run armed by hand
    never passed through launch, and the arming copy is then the only baseline it has.

    Returns ``(paths, status, detail)``, where ``status`` is one of exactly three values:
    - ``compared``      — the comparison ran; ``paths`` holds whatever drifted (empty means clean).
    - ``no-baseline``   — nothing to compare against, i.e. a run from before this gate existed.
    - ``unusable``      — a baseline exists but could not be used; ``detail`` says why.
    The last two are kept apart because collapsing them is what let a failed capture pass as a passing
    gate: announcing OK for a comparison that never happened is worse than having no gate.
    """
    if not target_name:
        return [], DriftCheck.NO_BASELINE, ""
    frozen_path = run_folder.workflow_launch_spec_file(runs_dir, run_id)
    baseline_path = frozen_path if os.path.isfile(frozen_path) else (
        run_folder.armed_target_spec_file(runs_dir, run_id))
    if not os.path.isfile(baseline_path):
        return [], DriftCheck.NO_BASELINE, ""
    try:
        with open(baseline_path, encoding="utf-8") as baseline_file:
            baseline = json.load(baseline_file)
    except (OSError, ValueError) as error:
        return [], DriftCheck.UNUSABLE, f"the run's baseline target spec could not be read: {error}"
    sealed = _sealed_spec_digest(runs_dir, run_id, database_path) if baseline_path == frozen_path else ""
    if sealed and not hmac.compare_digest(sealed, _spec_digest(baseline)):
        # The baseline itself was edited. Comparing against it would report clean for exactly the run
        # that tampered with it, so this is unusable rather than a clean comparison.
        return [], DriftCheck.UNUSABLE, "the launch spec freeze differs from its engine-owned record"
    try:
        current_spec = load_spec_for_run(
            runs_dir, run_id, target_name, load_spec=load_spec, database_path=database_path,
        )
    except (OSError, ValueError) as error:
        return [], DriftCheck.UNUSABLE, f"the run's target bundle could not be verified: {error}"
    if current_spec is None:
        return [], DriftCheck.UNUSABLE, "the target spec is gone since the run was launched"
    # Resolved from the baseline, not from the current spec: the baseline is the authorised one, and
    # `scenario_type` is itself protected, so an edit to it is reported by the comparison rather than
    # silently choosing which paths the comparison uses.
    changed = targets_mod.authorization_facts_changed(
        baseline, current_spec.to_dict(),
        scenario_paths=scenarios_registry_mod.authorization_spec_paths_for(baseline))
    return changed, DriftCheck.COMPARED, ""


def require_spec_authority(runs_dir, run_id, target_name, *, load_spec, moment, database_path=""):
    """Refuse to carry a run past ``moment`` unless what authorises it is what it was launched with.

    The audit calls `spec_authority_drift` directly because it reports every gate rather than stopping
    at the first, and because a run that predates the gate must still be auditable. A mid-run caller has
    nothing to report to, so every answer but a clean comparison stops it — including `no-baseline`,
    which says the check did not happen rather than that it passed.
    """
    paths, status, detail = spec_authority_drift(
        runs_dir, run_id, target_name, load_spec=load_spec, database_path=database_path)
    if status == DriftCheck.UNUSABLE:
        raise SpecAuthorityDrift(f"this run's authority could not be checked {moment}: {detail}")
    if status == DriftCheck.NO_BASELINE:
        raise SpecAuthorityDrift(
            f"this run has no baseline spec to check its authority against {moment}")
    if paths:
        raise SpecAuthorityDrift(
            f"target spec changed what authorises this run {moment} "
            f"({', '.join(paths[:8])}); restart with reviewed facts")
