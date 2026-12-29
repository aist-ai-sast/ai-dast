"""Stable policy values shared by the agent contract registry and result applicators."""

from dastlib.domain import plan_models as plan_models_mod

AGENT_CHECK_PHASE = plan_models_mod.SECTION_PHASE[plan_models_mod.PlanSection.EXPLORE]
DISCOVERY_WITHHELD_PAYLOAD_FIELDS = ("candidate_findings", "validation_candidates")
#: What a verdict says about another one that only the queue review, which reads them all, may state.
REVIEW_OWNED_VERDICT_FIELDS = ("refuted", "shown_by", "related_by", "left_to_report")
#: What a check may not state: the review's fields, and the answer only a re-test gives.
CHECK_WITHHELD_VERDICT_FIELDS = (*REVIEW_OWNED_VERDICT_FIELDS, "fixed_part")
