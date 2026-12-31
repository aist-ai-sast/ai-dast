"""Closed-schema validation for agent-authored terminal results."""

from __future__ import annotations

from collections.abc import Mapping

from pydantic import ValidationError

from dastlib.domain import agent_execution_models, workflow_models
from dastlib.domain.agent_execution_models import AgentOutcome
from dastlib.domain.answer_facts import AnswerFacts, with_facts
from dastlib.domain.domain_base import refused_fields
from dastlib.domain.operation_models import SessionWait
from dastlib.workflow.agent_result_models import AgentResultInvalid, HeldAgentDecision


def parse_structured_result(model, raw, *, contract_name, extra="forbid", facts: AnswerFacts | None = None):
    """Apply the declared model without guessing missing fields; `facts` lets it judge the answer against its run."""
    try:
        return model.model_validate(raw, extra=extra, context=with_facts(facts))
    except ValidationError as error:
        raise AgentResultInvalid(
            f"structured result does not satisfy {contract_name}: {refused_fields(error, 'result')}") from None


def without_withheld_fields(raw, contract_name, *, accepted=False):
    """Drop the fields this contract does not accept and return the stated ones for operator notice.

    An `accepted` result being published again keeps its payload: the host has since written its own fields there.
    """
    known = {name.value for name in workflow_models.AgentContractName}
    if not isinstance(raw, Mapping) or contract_name not in known:
        return raw, ()
    from dastlib.workflow.agent_contracts import contract_for

    contract = contract_for(contract_name)
    withheld = [field for field in contract.withheld_result_fields() if raw.get(field)]
    kept = {key: value for key, value in raw.items() if key not in withheld}
    if "payload" in kept and not accepted:
        kept["payload"] = _without_names(kept["payload"], contract.withheld_payload_fields, withheld)
    return kept, tuple(dict.fromkeys(withheld))


def _without_names(value, names, stated):
    """`value` without the named fields wherever they stand, as the schema withholds them; adds the filled ones to
    `stated`."""
    if isinstance(value, Mapping):
        stated.extend(name for name in names if value.get(name))
        return {key: _without_names(item, names, stated) for key, item in value.items() if key not in names}
    return [_without_names(item, names, stated) for item in value] if isinstance(value, list) else value


def validate_agent_result(decision, raw, *, facts: AnswerFacts | None):
    """Validate the exact contract and common permissions before any owner write.

    Without `facts` the answer is one already accepted: it is not compared with the run again, only with its own model.
    """
    decision = HeldAgentDecision.model_validate(decision)
    contract_name = decision.agent_contract
    from dastlib.workflow.agent_contracts import contract_for

    contract = contract_for(contract_name)
    model = contract.answer_model(decision.packet if contract.result_kinds else None)
    result = _parse_contract_result(contract, model, contract_name, raw, facts)
    _require_the_held_job(decision, result)
    if result.outcome is agent_execution_models.AgentOutcome.WAITING:
        if not contract.delegates_operations(decision.work_order.launch_mode):
            raise AgentResultInvalid("this job may not delegate a live operation")
        if isinstance(result.operation, SessionWait):
            raise AgentResultInvalid(
                "a wait on the session's own background work is kept only inside a job session the runner "
                "spawned; wait for that work to end, then return the result")
    return result


def _parse_contract_result(contract, model, contract_name, raw, facts):
    original, rejected = None, []
    if contract.allow_new_jobs and isinstance(raw, Mapping) and raw.get("outcome") == AgentOutcome.COMPLETED:
        original = raw.get("new_jobs", [])
        valid = []
        for proposal in original if isinstance(original, list) else [original]:
            try:
                valid.append(agent_execution_models.AgentNewJob.model_validate(proposal))
            except ValidationError as error:
                locations = [".".join(str(part) for part in issue["loc"]) for issue in error.errors()]
                rejected.append((proposal, "Child proposal schema rejected: " + ", ".join(locations)))
        raw = dict(raw, new_jobs=valid)
    result = parse_structured_result(model, raw, contract_name=contract_name, facts=facts)
    if rejected:
        result.retain_rejected_new_jobs(original, rejected)
    return result


def _require_the_held_job(decision, result):
    expected = (decision.run_id, decision.job_id, decision.attempt)
    actual = (result.run_id, result.job_id, result.attempt)
    if actual != expected:
        raise AgentResultInvalid(f"result identity {actual!r} does not match held claim {expected!r}")
