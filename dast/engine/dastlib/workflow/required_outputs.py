"""Verify each workflow output against the durable artifact that owns it."""

from __future__ import annotations

import os

from dastlib import finding_sidecar, kernel as kernel_mod, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    check_result_models,
    runbook_artifact_models as runbook_models_mod,
)
from dastlib.workflow.result_identity import (
    expected_result_check_ids,
    registered_check_mismatch,
    registered_check_source,
)


class RequiredOutputVerifier:
    """Read declared job outputs through their canonical artifact owners."""

    def __init__(
        self,
        runs_dir,
        *,
        reports_dir="",
        validators=None,
        environment_runbook_validator=None,
    ):
        self.runs_dir = runs_dir
        self.reports_dir = reports_dir
        self.validators = validators if validators is not None else {}
        self.environment_runbook_validator = environment_runbook_validator

    def holds(self, run_id, job, requirement, result):
        """Whether a declared output exists in its durable owner.

        Addressable outputs are read from run artifacts. A bare output must be acknowledged by the
        structured result; a settled outcome alone does not satisfy it.
        """
        requirement = str(requirement or "").strip()
        if not requirement:
            return False
        relative = self._artifact_path(requirement)
        if relative:
            return self._artifact_holds(run_id, job, relative)
        if requirement.startswith("run-state:"):
            return self._run_state_holds(run_id, requirement)
        if requirement.startswith("verdicts:"):
            return self._verdicts_hold(run_id, job, requirement)
        if requirement == "verification:inputs":
            return self._verification_holds(run_id, job)
        if requirement == "prod-validation:inputs":
            return self._production_validation_holds(run_id, job)
        if requirement == "findings:inputs":
            return self._findings_hold(run_id, job)
        if requirement == "tracker-record:inputs":
            return self._tracker_records_hold(run_id, job)
        outputs = result.get("outputs") if isinstance(result, dict) else ()
        declared = {str(value) for value in outputs} if isinstance(outputs, list) else set()
        return requirement in declared or bool(result.get(requirement))

    @staticmethod
    def _artifact_path(requirement):
        if requirement.startswith("artifact:"):
            return requirement.removeprefix("artifact:")
        return requirement if "/" in requirement else ""

    def _artifact_holds(self, run_id, job, relative):
        run_dir = os.path.realpath(run_folder.run_dir(self.runs_dir, run_id))
        candidate = os.path.realpath(os.path.join(run_dir, relative))
        if not (candidate.startswith(run_dir + os.sep) and os.path.isfile(candidate)):
            return False
        if relative == "artifacts/recon.json":
            payload = kernel_mod.json_file_or_default(candidate, {})
            artifact = artifact_models_mod.ReconArtifact.model_validate(payload)
            return bool(
                artifact.target and (artifact.observations or artifact.candidate_surfaces or artifact.anomalies)
            )
        if relative == "artifacts/runbook.json" and job.job_id == "phase-3-environment-preparation":
            payload = kernel_mod.json_file_or_default(candidate, None)
            if not isinstance(payload, dict) or not payload:
                return False
            artifact = runbook_models_mod.RunbookArtifact.model_validate(payload)
            return bool(
                self.environment_runbook_validator
                and self.environment_runbook_validator(job, artifact, run_id=run_id)
            )
        if relative in {"artifacts/cleanup.json", "artifacts/skill-growth.json"}:
            validator = self.validators.get(relative)
            return bool(validator and validator(run_id, job, candidate))
        return True

    def _run_state_holds(self, run_id, requirement):
        flag = requirement.removeprefix("run-state:")
        state = kernel_mod.json_file_or_default(run_folder.run_state_file(self.runs_dir, run_id), {})
        return isinstance(state, dict) and bool(state.get(flag))

    def _verdicts_hold(self, run_id, job, requirement):
        selector = requirement.removeprefix("verdicts:")
        rows = kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        rows = rows if isinstance(rows, list) else []
        if selector == "inputs":
            # The ids this job's result must carry are the identity owner's answer, not a second
            # reading of the same job: a gate looking for an id the packet never reserved can never
            # be satisfied, and one looking for fewer accepts a verdict no reserved slot covers.
            registered_ids = expected_result_check_ids(self.runs_dir, run_id, job)
            return bool(job.inputs) and all(
                (
                    (source := registered_check_source(self.runs_dir, run_id, registered_id)) is not None
                    and any(
                        isinstance(row, dict)
                        and str(row.get("check_id") or "") == registered_id
                        and not registered_check_mismatch(
                            source,
                            asset=str(row.get("target") or ""),
                        )
                        for row in rows
                    )
                )
                for registered_id in registered_ids
            )
        return any(isinstance(row, dict) and str(row.get("check_id") or "").startswith(selector) for row in rows)

    def _verification_holds(self, run_id, job):
        artifacts = self._verification_artifacts(run_id)
        verdict_rows = kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        verdict_rows = verdict_rows if isinstance(verdict_rows, list) else []
        return bool(job.inputs) and all(
            any(self._verification_matches(item, artifact, job, verdict_rows) for artifact in artifacts)
            for item in job.inputs
        )

    def _verification_artifacts(self, run_id):
        directory = run_folder.verify_dir(self.runs_dir, run_id)
        if not os.path.isdir(directory):
            return []
        artifacts = []
        for name in os.listdir(directory):
            if name.endswith(".json"):
                payload = kernel_mod.json_file_or_default(os.path.join(directory, name), {})
                if isinstance(payload, dict):
                    artifacts.append(payload)
        return artifacts

    @staticmethod
    def _verification_matches(item, artifact, job, verdict_rows):
        from dastlib.domain.verify_artifact_models import VerificationArtifact

        return VerificationArtifact.model_validate(artifact).matches(
            item=item, target=job.scope[0] if job.scope else "", source_verdict_id=job.source_verdict_id,
            verdict_rows=[row for row in verdict_rows if isinstance(row, dict)],
        )

    def _production_validation_holds(self, run_id, job):
        rows = kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        rows = rows if isinstance(rows, list) else []
        return bool(job.inputs) and all(self._production_verdict_exists(item, job, rows) for item in job.inputs)

    @staticmethod
    def _production_verdict_exists(item, job, rows):
        results = check_result_models.RecordedCheckResults.from_list(rows)
        identity = results.identity_of(check_result_models.ResultAddress(
            verdict_id=job.source_verdict_id, item=item, target=job.scope[0] if job.scope else "",
        ))
        source = results.select(verdict_id=identity) if identity else None
        if source is None or check_result_models.is_production_validation(source.check_id):
            return False
        # A PRODVAL row, not merely a row that speaks for production: `production_status_rows` falls back
        # to the source itself when the source's own asset IS the production asset, and a prodval job
        # minted with no target resolves such a source — so the job would settle having recorded nothing.
        return any(
            check_result_models.is_production_validation(row.check_id)
            for row in check_result_models.production_status_rows(results.rows, source, job.validation_asset)
        )

    def _findings_hold(self, run_id, job):
        if not self.reports_dir:
            return False
        stored = finding_sidecar.for_run(self.reports_dir, run_id)
        results = check_result_models.RecordedCheckResults.from_list(
            kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        )

        def matches(item):
            if len(job.scope) != 1:
                return any(row.readable and row.source_item == item for row in stored)
            return len(finding_sidecar.for_result_identity(
                stored, item=item, target=job.scope[0], verdict_id=job.source_verdict_id,
                verdict_rows=results.to_list(),
            )) == 1


        return bool(job.inputs) and all(
            matches(item)
            for item in job.inputs
        )

    def _tracker_records_hold(self, run_id, job):
        from dastlib import tracker

        payload = kernel_mod.json_file_or_default(
            run_folder.artifact_file(self.runs_dir, run_id, "tracker-created.json"), {}
        )
        records = payload.get("records") if isinstance(payload, dict) else []
        return bool(job.inputs) and all(
            any(
                isinstance(record, dict) and record.get("finding") == item and record.get("key") and record.get("url")
                and tracker.record_matches(self.runs_dir, run_id, record, job.source_verdict_id)
                for record in (records or [])
            )
            for item in job.inputs
        )
