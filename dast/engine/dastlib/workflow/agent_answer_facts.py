"""The facts of a live run that an agent's answer is validated with."""

from __future__ import annotations

import os
from functools import cached_property

from dastlib import authored_files, oob as oob_mod, prepared_runbook, run_folder
from dastlib.domain import agent_execution_models, check_result_models, runbook_artifact_models
from dastlib.domain.workflow_models import RepairResultInvalid, refuse_unauthorized_publications
from dastlib.findings import aist_validation as aist_validation_mod, check_publication as check_publication_mod
from dastlib.run import activity_evidence as activity_evidence_mod, liveness, teardown as teardown_mod
from dastlib.run.check_growth import GrowthStore, Turn


class RunAnswerFacts:
    """`domain.answer_facts.AnswerFacts` of one held job, read only when a rule asks for them."""

    def __init__(self, layout, decision, *, store, redactor):
        self._layout = layout
        self._decision = decision
        self._store = store
        self._redactor = redactor
        self._proved_cleanup = None

    @cached_property
    def packet(self) -> agent_execution_models.AgentExecutionInput:
        return self._decision.packet

    def handed(self, name):
        from dastlib.workflow.agent_contracts import contract_for

        return contract_for(self._decision.agent_contract).context_model.handed(self.packet, name)

    @cached_property
    def _evidence(self):
        return activity_evidence_mod.citable(self._layout.runs_dir, self._decision.run_id)

    def evidence_fault(self, cited) -> str:
        return activity_evidence_mod.fault(cited, self._evidence)

    @cached_property
    def recorded_results(self) -> check_result_models.RecordedCheckResults:
        return check_publication_mod.recorded_results(self._layout.runs_dir, self._decision.run_id)

    def callback_fault(self) -> str:
        address = oob_mod.ChannelAddress(self._layout.runs_dir, self._decision.run_id, self._decision.job_id)
        try:
            if not oob_mod.reached(address):
                return ""
            if oob_mod.refused(address):
                return "this job's channel refused its poll"
        except oob_mod.OobError as error:
            return str(error)
        channel = oob_mod.read_channel(address)
        return "" if channel.usable else f"this job's channel is {channel.status} ({channel.detail})"

    @cached_property
    def runbook(self) -> runbook_artifact_models.RunbookArtifact:
        return prepared_runbook.read(self._layout.runs_dir, self._decision.run_id)

    @cached_property
    def opened_draft(self) -> str | None:
        growth = GrowthStore(self._layout.runs_dir, self._decision.run_id).growing(self._decision.work_order.skill)
        return growth.text if growth.turn() == Turn.AUTHOR else None

    def drafted(self) -> str:
        """The text the job wrote; ValueError when it cannot be read."""
        return GrowthStore(self._layout.runs_dir, self._decision.run_id).drafted(
            self._decision.job_id, self._decision.work_order.skill)

    def draft_fault(self) -> str:
        try:
            self.drafted()
        except ValueError as error:
            return str(error)
        return ""

    def holds_file(self, reference) -> bool:
        run_dir = os.path.realpath(run_folder.run_dir(self._layout.runs_dir, self._decision.run_id))
        try:
            authored_files.regular_file_inside(run_dir, os.path.realpath(os.path.join(run_dir, reference)))
        except ValueError:
            return False
        return True

    def is_reviewed_document(self, path) -> bool:
        return bool(self._store.cleanup_runbook_reference(path, run_id=self._decision.run_id))

    def serving_fault(self, dependency) -> str:
        if liveness.serves(dependency.alive_command, layout=self._layout, run_id=self._decision.run_id) is False:
            return "alive_command does not exit 0: bring it up, correct the command, or record it unavailable"
        return ""

    def closing_faults(self, closing) -> tuple[str, ...]:
        judged = teardown_mod.judge_close(self._closing_job, closing)
        self._proved_cleanup = judged.cleanup
        return judged.faults

    @property
    def _closing_job(self):
        order = self._decision.work_order
        return teardown_mod.ClosingJob(
            runs_dir=self._layout.runs_dir, project_root=self._layout.project_root, run_id=self._decision.run_id,
            job_id=self._decision.job_id, attempt=self._decision.attempt, session_attempts=order.session_attempts,
            env_rules=order.env_rules, redactor=self._redactor)

    def keep_what_was_proved(self) -> None:
        """Record what a refused answer proved all the same: what a closer removed stays removed, and no later attempt
        is asked to prove it again."""
        if self._proved_cleanup is None:
            return
        with self._store.held_claim(self._decision.run_id, self._decision.job_id, self._decision.claim_token,
                                    attempt=self._decision.attempt):
            teardown_mod.store_cleanup(self._closing_job, self._proved_cleanup)

    def repair_fault(self, repair) -> str:
        try:
            refuse_unauthorized_publications(self._decision.work_order, repair.repair_publications)
        except RepairResultInvalid as error:
            return str(error)
        return ""

    def finding_faults(self, finding) -> tuple[str, ...]:
        # As it will be stored: a redaction marker can be longer than what it replaces.
        stored = self._redactor.payload(finding.model_dump(by_alias=True, exclude_unset=True))
        return aist_validation_mod.authoring_errors(type(finding).model_validate(stored))
