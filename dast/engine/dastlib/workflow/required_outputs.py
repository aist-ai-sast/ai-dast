"""The one evaluator of an output address: what a job declares it leaves, and what a scenario step settles on."""

from __future__ import annotations

import os

from dastlib import finding_sidecar, kernel as kernel_mod, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    check_result_models,
    prod_access_models as prod_access_models_mod,
    runbook_artifact_models as runbook_models_mod,
)
from dastlib.domain.workflow_models import CoreJob, DerivedQueueName, OutputKind, RequiredOutput
from dastlib.run import run_state_store as run_state_store_mod
from dastlib.workflow.result_identity import (
    expected_result_check_ids,
    registered_check_mismatch,
    registered_check_source,
)

#: Artifacts whose check belongs to a service the store is composed with, keyed by run path. Absent from
#: the composition, such an artifact does not hold: the store cannot judge it, so it does not settle on it.
_INJECTED_ARTIFACT_RULES = frozenset({"artifacts/cleanup.json", "artifacts/skill-growth.json"})


class RequiredOutputVerifier:
    """Judge an output address against the durable artifact that owns it, with one rule per artifact.

    A job's declared output and a scenario step's completion name the same addresses, and a step's job
    declares its completion as its output, so both are judged here. Verdicts are read through the refusing
    reader unless the caller hands over the ones it holds: this answer settles work, and a torn results
    file read as "no verdicts" settles it on the wrong cause.
    """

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

    def holds(self, run_id, job, requirement, result, *, state=None, results=None):
        """Whether a declared output exists in its durable owner.

        An addressed output, or a bare run path, is read from the run's artifacts. A bare token must be
        listed in the `outputs` of the settlement `result` carries; a settled outcome alone does not
        satisfy it. `state` and `results` are the run state and verdicts of a caller judging from one
        snapshot.
        """
        requirement = str(requirement or "").strip()
        if not requirement:
            return False
        kind, value = OutputKind.split(requirement)
        if kind is None and "/" in requirement:
            kind, value = OutputKind.ARTIFACT, requirement
        if kind is not None:
            return _ADDRESS_RULES[kind](self, run_id, job, value, state=state, results=results)
        rule = _INPUT_RULES.get(requirement)
        if rule is not None:
            return rule(self, run_id, job, self._results(run_id, results))
        outputs = result.get("outputs") if isinstance(result, dict) else ()
        declared = {str(value) for value in outputs} if isinstance(outputs, list) else set()
        return requirement in declared

    def step_settled(self, run_id, step, *, state=None, results=None):
        """Whether a scenario step's completion holds, by the rule its job's declared output is judged by.

        A completion is an address in the closed `OutputKind` vocabulary. Any other form is refused rather
        than read as a bare token, because no result acknowledges a step.
        """
        kind, _value = OutputKind.split(step.completion)
        if kind is None:
            raise ValueError(f"completion condition {step.completion!r} is not one this engine reads")
        return self.holds(run_id, None, step.completion, None, state=state, results=results)

    def _results(self, run_id, results):
        if results is not None:
            return results
        # Imported here: `check_publication` reaches the store that composes this verifier.
        from dastlib.findings import check_publication

        return check_publication.recorded_results(self.runs_dir, run_id)

    def _artifact_holds(self, run_id, job, relative, *, state=None, results=None):
        run_dir = os.path.realpath(run_folder.run_dir(self.runs_dir, run_id))
        candidate = os.path.realpath(os.path.join(run_dir, relative))
        if not (candidate.startswith(run_dir + os.sep) and os.path.isfile(candidate)):
            return False
        if relative in _INJECTED_ARTIFACT_RULES:
            validator = self.validators.get(relative)
            return bool(validator and validator(run_id, job, candidate))
        rule = _ARTIFACT_RULES.get(relative)
        return True if rule is None else rule(self, run_id, job, candidate, results)

    def _recon_is_research(self, _run_id, _job, path, _results):
        payload = kernel_mod.json_file_or_default(path, {})
        return not artifact_models_mod.ReconArtifact.model_validate(payload).research_shortfall()

    def _collection_is_passive(self, _run_id, _job, path, _results):
        payload = kernel_mod.json_file_or_default(path, None)
        return bool(
            isinstance(payload, dict)
            and isinstance(payload.get("hosts"), list)
            and payload["hosts"]
            and isinstance(payload.get("sources"), list)
            and payload["sources"]
            and payload.get("passive_only") is True
        )

    def _prod_access_settles(self, run_id, _job, path, results):
        # A pre-finding ``not-required`` measurement cannot settle later production work.
        payload = kernel_mod.json_file_or_default(path, None)
        if isinstance(payload, dict) and payload.get("status") != prod_access_models_mod.NOT_REQUIRED:
            return True
        # Imported here: `facts` reaches the store that composes this verifier.
        from dastlib.workflow import facts as facts_mod

        return not facts_mod.queue_candidates_for_run(
            self.runs_dir, run_id, DerivedQueueName.PRODVAL, self._results(run_id, results),
        )

    def _environment_runbook_holds(self, run_id, job, path, _results):
        if job is None or job.job_id != CoreJob.ENVIRONMENT_PREPARATION:
            return True
        payload = kernel_mod.json_file_or_default(path, None)
        if not isinstance(payload, dict) or not payload:
            return False
        artifact = runbook_models_mod.RunbookArtifact.model_validate(payload)
        return bool(
            self.environment_runbook_validator
            and self.environment_runbook_validator(job, artifact, run_id=run_id)
        )

    def _run_state_holds(self, run_id, _job, flag, *, state=None, results=None):
        current = state if state is not None else run_state_store_mod.load_run_state(self.runs_dir, run_id)
        return bool(getattr(current, flag, False))

    def _verdicts_hold(self, run_id, job, selector, *, state=None, results=None):
        results = self._results(run_id, results)
        if OutputKind.VERDICTS.of(selector) == RequiredOutput.VERDICTS_INPUTS:
            if job is None or not job.inputs:
                return False
            # The ids this job's result must carry are the identity owner's answer, not a second
            # reading of the same job: a gate looking for an id the packet never reserved can never
            # be satisfied, and one looking for fewer accepts a verdict no reserved slot covers.
            return all(
                (source := registered_check_source(self.runs_dir, run_id, registered_id)) is not None
                and any(
                    str(row.check_id or "") == registered_id
                    and not registered_check_mismatch(source, asset=str(row.target or ""))
                    for row in results.rows
                )
                for registered_id in expected_result_check_ids(self.runs_dir, run_id, job, results=results)
            )
        return any(str(row.check_id or "").startswith(selector) for row in results.rows)

    def _verification_holds(self, run_id, job, results):
        artifacts = self._verification_artifacts(run_id)
        return bool(job.inputs) and all(
            any(self._verification_matches(item, artifact, job, results) for artifact in artifacts)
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
    def _verification_matches(item, artifact, job, results):
        from dastlib.domain.verify_artifact_models import VerificationArtifact

        return VerificationArtifact.model_validate(artifact).matches(
            item=item, target=job.scope[0] if job.scope else "", source_verdict_id=job.source_verdict_id,
            results=results,
        )

    def _production_validation_holds(self, _run_id, job, results):
        return bool(job.inputs) and all(self._production_verdict_exists(item, job, results) for item in job.inputs)

    @staticmethod
    def _production_verdict_exists(item, job, results):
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

    def _findings_hold(self, run_id, job, results):
        if not self.reports_dir:
            return False
        stored = finding_sidecar.for_run(self.reports_dir, run_id)

        def matches(item):
            if len(job.scope) != 1:
                return any(row.readable and row.source_item == item for row in stored)
            return len(finding_sidecar.for_result_identity(
                stored, item=item, target=job.scope[0], verdict_id=job.source_verdict_id,
                results=results,
            )) == 1

        return bool(job.inputs) and all(matches(item) for item in job.inputs)

    def _tracker_records_hold(self, run_id, job, results):
        from dastlib import tracker

        payload = kernel_mod.json_file_or_default(run_folder.tracker_created_file(self.runs_dir, run_id), {})
        records = payload.get("records") if isinstance(payload, dict) else []
        return bool(job.inputs) and all(
            any(
                isinstance(record, dict) and record.get("finding") == item and record.get("key") and record.get("url")
                and tracker.record_matches(results, record, job.source_verdict_id)
                for record in (records or [])
            )
            for item in job.inputs
        )


#: The rule for each addressed form. Every `OutputKind` member has one, reconciled below.
_ADDRESS_RULES = {
    OutputKind.ARTIFACT: RequiredOutputVerifier._artifact_holds,
    OutputKind.RUN_STATE: RequiredOutputVerifier._run_state_holds,
    OutputKind.VERDICTS: RequiredOutputVerifier._verdicts_hold,
}

#: The artifacts whose presence alone does not settle them, each with the rule that does.
_ARTIFACT_RULES = {
    "artifacts/recon.json": RequiredOutputVerifier._recon_is_research,
    "artifacts/recon-collection.json": RequiredOutputVerifier._collection_is_passive,
    "artifacts/prod-access.json": RequiredOutputVerifier._prod_access_settles,
    "artifacts/runbook.json": RequiredOutputVerifier._environment_runbook_holds,
}

#: The owner read for each `<owner>:inputs` output; `verdicts:inputs` is the `verdicts` form's.
_INPUT_RULES = {
    RequiredOutput.VERIFICATION_INPUTS: RequiredOutputVerifier._verification_holds,
    RequiredOutput.PROD_VALIDATION_INPUTS: RequiredOutputVerifier._production_validation_holds,
    RequiredOutput.FINDINGS_INPUTS: RequiredOutputVerifier._findings_hold,
    RequiredOutput.TRACKER_RECORD_INPUTS: RequiredOutputVerifier._tracker_records_hold,
}

if set(_ADDRESS_RULES) != set(OutputKind):
    raise RuntimeError(f"every output form needs one rule: {sorted(set(_ADDRESS_RULES) ^ set(OutputKind))}")
if set(_INPUT_RULES) != set(RequiredOutput) - {RequiredOutput.VERDICTS_INPUTS}:
    raise RuntimeError(
        "every owner-read output needs one rule: "
        f"{sorted(set(_INPUT_RULES) ^ (set(RequiredOutput) - {RequiredOutput.VERDICTS_INPUTS}))}"
    )
