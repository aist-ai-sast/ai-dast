"""The run artifacts an agent reads, by the name it knows them under.

Each entry maps what an agent reads to the model that defines it, so `dast schema` answers what
a field means from the model itself. A prose copy of the same answer drifts from the writer; this cannot.
"""

from __future__ import annotations

from dastlib.domain import (
    analysis_models,
    check_result_models,
    plan_models,
    resolved_target_models,
    target_context_models,
    workflow_models,
)

ARTIFACT_MODELS = {
    "check-plan": plan_models.CheckPlan,
    # One verdict, which is what `dast verdict` returns; the artifact is an array of these.
    "verdict": check_result_models.RecordedCheckResult,
    "run-state": plan_models.RunState,
    "resolved-target": resolved_target_models.ResolvedTarget,
    "target-context": target_context_models.TargetRuntimeContext,
    "change-analysis": analysis_models.ChangeAnalysis,
    "job-ledger": workflow_models.JobLedger,
}
