"""What a run recorded as prepared, for every reader that needs only its content.

Two readers parse the file themselves: the packet builder, which hashes what it read, and the required-output
check, which has to tell a missing record from an empty one."""

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.runbook_artifact_models import PreparedResource, RunbookArtifact


def read(runs_dir, run_id) -> RunbookArtifact:
    """What this run prepared; empty when there is no record or it is not JSON.

    A record of another shape raises `ValidationError`."""
    return RunbookArtifact.model_validate(
        kernel_mod.json_file_or_default(run_folder.runbook_file(runs_dir, run_id), {})
    )


def write(runs_dir, run_id, runbook: RunbookArtifact, redactor) -> None:
    """Replace the run's record with `runbook`."""
    kernel_mod.store_redacted_json(run_folder.runbook_file(runs_dir, run_id), runbook.model_dump(mode="json"), redactor)


def held_for(runs_dir, run_id, validation_asset) -> tuple[PreparedResource, ...]:
    """The resources a job may use: none for a production re-test, because the record describes the tested stand."""
    return () if validation_asset else read(runs_dir, run_id).in_use()
