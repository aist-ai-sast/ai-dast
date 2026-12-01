"""Stable policy values shared by the agent contract registry and result applicators."""

from dastlib.domain import plan_models as plan_models_mod

AGENT_CHECK_PHASE = plan_models_mod.SECTION_PHASE[plan_models_mod.PlanSection.EXPLORE]
DISCOVERY_WITHHELD_PAYLOAD_FIELDS = ("candidate_findings", "validation_candidates")
