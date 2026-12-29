"""Turns a request naming findings to re-test into the ordinary launch that re-tests them."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from dastlib import org_config as org_config_mod
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import LaunchInvocation
from dastlib.domain.plan_models import RunType
from dastlib.integration_contract import DastRetestRequest
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.run.retest_admission import RetestAdmission, RetestRefused
from dastlib.run.retest_planning import RetestPlanner
from dastlib.workflow.retested_finding import with_its_report


@dataclass(frozen=True, slots=True)
class RetestLaunch:
    """Completes a launch request from the findings it names, before the run exists.

    Judged once: a resumed run keeps the environment its launch recorded, whatever the target declares by then.
    """

    runtime: Any
    load_spec: Callable[..., Any]

    def complete(self, request, *, context: IntegrationContext | None, recorded: LaunchInvocation):
        """`request` with its run type, environment and findings settled; unchanged when it re-tests nothing."""
        if recorded.retest:
            self._refuse_objectives(request)
            return replace(request, retest=self._agreed(request, recorded))
        context = context or IntegrationContext()
        admitted = DastRetestRequest.from_wire(context.retest) if context.retest else None
        subjects = request.retest or (admitted.findings if admitted else ())
        if not subjects:
            if request.run_type == RunType.RETEST:
                raise RetestRefused("a re-test names at least one finding")
            return request
        self._refuse_objectives(request)
        self._refuse_other_scope(request)
        target = request.target or context.target
        admission = self._admission(target, request.run_id, context)
        environment = admission.admit(
            subjects,
            tier=request.tier or (admitted.tier if admitted else ""),
            stand=request.stand or (admitted.stand if admitted else ""),
        )
        layout = self.runtime.layout
        subjects = tuple(
            with_its_report(subject, row, runs_dir=layout.runs_dir, reports_dir=layout.reports_dir)
            for subject, row in zip(subjects, admission.planner.rows(subjects), strict=True)
        )
        return replace(
            request, retest=subjects, run_id=request.run_id or self._new_run_id(target, environment),
            **environment.launch_values())

    @staticmethod
    def _new_run_id(target, environment):
        """A run id no earlier launch took: a finding is re-tested as often as it is fixed, on one day too."""
        dated = snapshot_runtime_mod.resolve_run_id(
            "", stand=environment.stand or "select", run_type=RunType.RETEST, target_name=target)
        return f"{dated}_{uuid.uuid4().hex[:8]}"

    def _admission(self, target, run_id, context):
        return RetestAdmission.of(
            RetestPlanner.of(
                self.load_spec(self.runtime, target, run_id), target_name=target,
                runs_dir=self.runtime.layout.runs_dir, history_db=self.runtime.history_db(),
            ),
            parameters=context.parameters,
            org_default=org_config_mod.check_budget_default(self.runtime.settings.org),
        )

    @staticmethod
    def _agreed(request, recorded):
        asked = [subject.model_dump(exclude={"finding"}) for subject in request.retest]
        if asked and asked != [subject.model_dump(exclude={"finding"}) for subject in recorded.retest]:
            raise RetestRefused("the findings to re-test cannot change after run creation")
        return tuple(recorded.retest)

    @staticmethod
    def _refuse_objectives(request):
        if request.objectives or request.validation_requirements:
            raise RetestRefused("a re-test asks about its findings only and takes no objective of its own")

    @staticmethod
    def _refuse_other_scope(request):
        if request.run_type not in ("", RunType.RETEST):
            raise RetestRefused(f"a run that re-tests findings takes no other type, and {request.run_type!r} was given")
        if request.hosts or request.scope or request.env_rules:
            raise RetestRefused(
                "a re-test takes its hosts and rules from its findings; name another address on the finding instead"
            )
