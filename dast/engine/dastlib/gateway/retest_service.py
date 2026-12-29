"""Re-test requests as the gateway judges them: the same admission a command-line launch goes through."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib.integration_contract import ContractErrorCode, DastContractError, DastRetestRequest
from dastlib.registry import targets as targets_mod
from dastlib.run.retest_admission import RetestAdmission, RetestEnvironment, RetestRefused, RetestUnconfirmed
from dastlib.run.retest_planning import RetestPlanner
from dastlib.run.retest_preview import RetestPreview


@dataclass(frozen=True, slots=True)
class RetestService:
    """Judges one target's re-test requests."""

    runtime: object
    target_id: str
    spec: targets_mod.TargetSpec

    def environment(self, request: DastRetestRequest, parameters) -> RetestEnvironment:
        """The environment the run would prepare; a request the target cannot serve is refused here."""
        try:
            return self._admission(parameters).admit(request.findings, tier=request.tier, stand=request.stand)
        except RetestUnconfirmed as unconfirmed:
            raise DastContractError(ContractErrorCode.POLICY_DENIED, str(unconfirmed)) from unconfirmed
        except RetestRefused as refused:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, str(refused)) from refused

    def preview(self, request: DastRetestRequest, parameters) -> dict:
        return RetestPreview.of(
            self._admission(parameters), request.findings, tier=request.tier, stand=request.stand).to_wire()

    def _admission(self, parameters):
        planner = RetestPlanner.of(
            self.spec, target_name=self.target_id, runs_dir=self.runtime.layout.runs_dir,
            history_db=self.runtime.history_db,
        )
        return RetestAdmission.of(planner, parameters=parameters, org_default=self.runtime.check_budget_default)
