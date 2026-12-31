"""What the gateway admitted one run with, as its `integration-context.json` holds it."""

from __future__ import annotations

import json
from typing import Any, Self

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.domain_base import ArtifactModel, Count, Loose, Mapping, OmitWhenBlank, Text


class ExecutionPolicy(ArtifactModel):
    """What the operator's host allows a run, whatever its request asks for."""

    #: How many model sessions may run at once; zero when nothing stated one.
    session_capacity: Count = 0


class IntegrationContext(ArtifactModel):
    """The one per-run store of an integrator's request. An interactive run holds at most what its
    host recorded."""

    contract_version: Text = ""
    run_id: Text = ""
    target: Text = ""
    selected_stand: Mapping = {}
    #: `trigger` and `retest` stay as they were written: the integration contract parses them, and has to
    #: see a malformed one to refuse it.
    trigger: Any = None
    trigger_resolution: Any = None
    retest: OmitWhenBlank[Any] = None
    parameters: Mapping = {}
    integrator_name: Text = ""
    autonomous_policy: Mapping = {}
    #: Which of those answers the integrator never registered, so the run's authority stays readable.
    autonomous_policy_assumed: Loose = []
    aws_session_state: Text = ""
    created_at: Text = ""
    #: Added by the host runner. One this engine cannot read states nothing.
    execution_policy: ExecutionPolicy = ExecutionPolicy()
    source_commits: Mapping = {}

    @property
    def awaits_report(self) -> bool:
        """Whether an integrator requested this run, and so waits for its report.

        The host records its execution policy here for every run, so the file alone does not say it.
        """
        return bool(self.contract_version)

    @classmethod
    def read(cls, document: Any) -> Self | None:
        """`document` as a context, or `None` for one that is not an object: such a run carries no context."""
        return cls.model_validate(document) if isinstance(document, dict) else None

    @classmethod
    def carried(cls, runs_dir, run_id) -> Self | None:
        """The context this run carries, or `None` when it has none this engine can read."""
        return cls.read(kernel_mod.json_file_or_default(run_folder.integration_context_file(runs_dir, run_id), None))

    @classmethod
    def load(cls, runs_dir, run_id) -> Self:
        """This run's context, empty when it carries none."""
        return cls.carried(runs_dir, run_id) or cls()

    def to_json(self) -> str:
        return json.dumps(self.model_dump(exclude_unset=True), indent=2, sort_keys=True)
