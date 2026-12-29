"""Dependency-neutral facts read directly from immutable run artifacts."""

from pydantic import ValidationError

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.artifact_models import TrackerSyncStatus
from dastlib.domain.launch_models import WorkflowLaunch
from dastlib.domain.policy import ConnectionMode
from dastlib.domain.run_work import RunWork


def tracker_is_enabled(runs_dir, run_id):
    """Return whether the armed target enables tracker synchronization."""
    armed = run_folder.armed_target_spec(runs_dir, run_id) or {}
    tracker = armed.get("tracker")
    return isinstance(tracker, dict) and bool(tracker.get("enabled"))


def tracker_status(runs_dir, run_id):
    """The status the tracker sync recorded, or `None` when it recorded none this run can use.

    A word the sync never writes answers `None`: it is a damaged artifact, not an answer.
    """
    payload = kernel_mod.jload(run_folder.known_issues_file(runs_dir, run_id), {})
    recorded = str(payload.get("status") or "") if isinstance(payload, dict) else ""
    return TrackerSyncStatus(recorded) if recorded in TrackerSyncStatus.recorded_by_sync() else None


class UnreadableLaunch(ValueError):
    """The run's launch record is present and cannot be read, so its preparation is unknown."""


def launch(runs_dir, run_id):
    """This run's immutable launch record, through the model its coordinator writes it with.

    An absent or unparseable file answers as an empty launch, which is what every caller treats as
    "this run has not been prepared". A present document degrades FIELD BY FIELD: every field of
    `WorkflowLaunch` is tolerant, so a value this engine cannot read costs that value and nothing
    else. That matters because the chain `prepared.auth.missing_account_refs` → the fact → the
    Phase-1 provisioning job is gated on one tuple: a reader that discarded the record over an
    unrelated bad field would mint no provisioning job AND stop the verification stage applying, and
    the run would test unauthenticated with nothing failing.

    The refusal below is therefore a backstop for a field declared without a tolerant annotation, not
    a path any document reaches. It is raised rather than swallowed because `facts` maps it to the
    `UnreadableAuthority` the CLI already classifies as a refusal, and the sibling authority artifact
    four lines from its reader fails closed the same way.
    """
    payload = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(runs_dir, run_id), {})
    try:
        return WorkflowLaunch.model_validate(payload)
    except ValidationError as unreadable:
        raise UnreadableLaunch(
            f"this run's launch record carries a value no field of it can read: {unreadable}"
        ) from unreadable


def run_work(runs_dir, run_id):
    """The work this run owes for the kind of run it was launched as."""
    return RunWork.of(launch(runs_dir, run_id).prepared.run_type)


def assessments(runs_dir, run_ids):
    """Those of `run_ids` that studied the target itself, in the order given.

    What changed since the last run is asked of these alone: a re-test looks at its findings, so a change it
    ran past has still been seen by nobody.
    """
    return [run_id for run_id in run_ids if run_work(runs_dir, run_id).scenario_steps]


def env_rules(runs_dir, run_id):
    """The environment rules this run operates under: the baseline's, else the launch preparation's.

    One owner because two decisions turn on it — whether the run owes environment preparation, and
    whether Phase 9 must verify cleanup before dropping the connection — and a run whose two answers
    disagree verifies cleanup it was never asked to do, or skips cleanup it owes.

    The baseline is read first because that is the order both callers used, but nothing writes
    `env_rules` into it today (`snapshot_runtime.snapshot_baseline_meta` writes `connection` and not
    this), so in practice the launch preparation answers for every run at every phase.
    """
    baseline = run_folder.meta(runs_dir, run_id)
    return str(baseline.get("env_rules") or "") or launch(runs_dir, run_id).prepared.env_rules


def connection_mode(runs_dir, run_id):
    """How this run's host networking was raised, so teardown drops the same thing.

    `direct` is the default and it is also a successful drop that drops nothing, so a run whose mode
    is lost reports a clean teardown with its tunnel still up — which is why both readers take it
    from here rather than spelling the fallback out twice.
    """
    baseline = run_folder.meta(runs_dir, run_id)
    return str(baseline.get("connection") or launch(runs_dir, run_id).connection or ConnectionMode.DIRECT)
