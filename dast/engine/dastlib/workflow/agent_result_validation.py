"""Closed-schema validation for agent-authored terminal results."""

from __future__ import annotations

import json
from collections.abc import Mapping

from pydantic import ValidationError

from dastlib.domain import agent_execution_models, runbook_artifact_models, workflow_models
from dastlib.domain.agent_execution_models import AgentOutcome, RequirementOutcome, is_package_name
from dastlib.domain.operation_models import SessionWait
from dastlib.workflow.agent_result_models import AgentResultInvalid, HeldAgentDecision


def parse_structured_result(model, raw, *, contract_name, extra="forbid"):
    """Apply the declared model without guessing missing fields or disclosing invalid inputs."""
    try:
        return model.model_validate(raw, extra=extra)
    except ValidationError as error:
        problems = "; ".join(
            f"{'/'.join(map(str, issue['loc']))}: {issue['msg']} [{issue['type']}]"
            for issue in error.errors(include_input=False, include_context=False)
        )
        raise AgentResultInvalid(f"structured result does not satisfy {contract_name}: {problems}") from None


def without_runbook_surplus(raw, contract_name):
    """Ignore unknown runbook siblings while keeping the accepted schema closed."""
    contracts = workflow_models.AgentContractName
    if (
        contract_name not in {contracts.ACCOUNT_PROVISION, contracts.ENVIRONMENT_PREPARATION}
        or not isinstance(raw, Mapping)
    ):
        return raw, ()
    payload = raw.get("payload")
    runbook = payload.get("runbook") if isinstance(payload, Mapping) else None
    if not isinstance(runbook, Mapping):
        return raw, ()
    accepted = runbook_artifact_models.RunbookArtifact.accepted_fields()
    surplus = tuple(sorted(str(key) for key in runbook if key not in accepted))
    if not surplus:
        return raw, ()
    normalized = dict(raw)
    normalized_payload = dict(payload)
    normalized_payload["runbook"] = {key: value for key, value in runbook.items() if key in accepted}
    normalized["payload"] = normalized_payload
    return normalized, surplus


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


def validate_agent_result(decision, raw):
    """Validate the exact contract and common permissions before any owner write."""
    decision = HeldAgentDecision.model_validate(decision)
    contract_name = decision.agent_contract
    from dastlib.workflow.agent_contracts import contract_for

    contract = contract_for(contract_name)
    result = _parse_contract_result(contract, contract_name, raw)
    _validate_result_permissions(decision, contract, result)
    if result.outcome is agent_execution_models.AgentOutcome.WAITING:
        if not contract.delegates_operations(decision.work_order.launch_mode):
            raise AgentResultInvalid("this job may not delegate a live operation")
        if isinstance(result.operation, SessionWait):
            raise AgentResultInvalid(
                "a wait on the session's own background work is kept only inside a job session the runner "
                "spawned; wait for that work to end, then return the result")
        return result
    _validate_assigned_requirements(decision, result)
    _validate_degradation_caveats(decision, result)
    return result


def _parse_contract_result(contract, contract_name, raw):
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
    result = parse_structured_result(contract.result_model, raw, contract_name=contract_name)
    if rejected:
        result.retain_rejected_new_jobs(original, rejected)
    return result


def _validate_result_permissions(decision, contract, result):
    expected = (decision.run_id, decision.job_id, decision.attempt)
    actual = (result.run_id, result.job_id, result.attempt)
    if actual != expected:
        raise AgentResultInvalid(f"result identity {actual!r} does not match held claim {expected!r}")
    carried = [field for field in contract.withheld_result_fields() if getattr(result, field)]
    if carried:
        raise AgentResultInvalid(f"{decision.agent_contract} cannot return {', '.join(carried)}")
    if any(not is_package_name(package) for package in result.host_packages):
        raise AgentResultInvalid("host_packages accepts distro package names only")
    if result.outcome == AgentOutcome.COMPLETED and result.host_packages:
        raise AgentResultInvalid("a completed result cannot request missing host packages")
    if result.outcome == AgentOutcome.FAILED and (result.new_jobs or result.scope_relations):
        raise AgentResultInvalid("a failed result cannot publish scope relations or child jobs")


def _model_payload(model):
    return model.model_dump(mode="json", exclude_none=True)


def _validate_assigned_requirements(decision, result):
    declared = {row.id: row.required for row in decision.work_order.validation_requirements}
    outcomes = {row.id: row.outcome for row in result.validation_requirements}
    if len(outcomes) != len(result.validation_requirements) or set(outcomes) != set(declared):
        raise AgentResultInvalid(
            f"validation_requirements needs one row for each assigned id and no other: assigned {sorted(declared)}, "
            f"returned {sorted(row.id for row in result.validation_requirements)}")
    unsatisfied = [
        name for name, required in declared.items() if required and outcomes[name] != RequirementOutcome.PASSED
    ]
    if result.outcome == AgentOutcome.COMPLETED and unsatisfied:
        raise AgentResultInvalid(f"required validation did not pass: {unsatisfied}")
    if result.outcome == AgentOutcome.COMPLETED and not _model_payload(result.payload):
        raise AgentResultInvalid("a completed result needs its contract payload")


def _validate_degradation_caveats(decision, result):
    try:
        prepared = json.loads(decision.agent_input) if decision.agent_input else {}
    except ValueError as error:
        raise AgentResultInvalid(f"held agent input is not valid JSON: {error}") from error
    authority = prepared.get("authority") if isinstance(prepared, dict) else {}
    caveats = authority.get("degradation_caveats") if isinstance(authority, dict) else ()
    rendered = json.dumps(_model_payload(result), ensure_ascii=False, sort_keys=True)
    # Escaped as the rendered result is, or a caveat holding a quote or a newline is never found in it.
    missing_caveats = [str(caveat) for caveat in (caveats or ())
                       if json.dumps(str(caveat), ensure_ascii=False)[1:-1] not in rendered]
    if missing_caveats:
        raise AgentResultInvalid(f"result did not preserve assigned degradation caveats verbatim: {missing_caveats}")
