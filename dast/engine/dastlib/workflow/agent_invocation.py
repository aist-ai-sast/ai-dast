"""Assemble and persist the prepared input for one claimed agent job."""

from __future__ import annotations

import dataclasses
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from dastlib import kernel as kernel_mod, org_config as org_config_mod, run_folder
from dastlib.credentials_store import CredentialsStoreState, absent_credentials
from dastlib.domain import (
    agent_execution_models as execution_models,
    policy as policy_mod,
    resolved_target_models,
)
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import WorkflowLaunch
from dastlib.domain.workflow_models import (
    AGENT_EXECUTION_VERSION,
    VERDICT_AUTHORING_CONTRACTS,
    JobExecutor,
    JobLedger,
    LaunchMode,
    WorkflowJob,
    holds_research_reservation,
)
from dastlib.run import lifecycle, run_prep as run_prep_mod
from dastlib.workflow import facts, result_identity
from dastlib.workflow.agent_input_context import is_unread
from dastlib.workflow.agent_input_models import (
    AgentInputBuildError,
    BuiltAgentInvocation,
    LaunchPolicyProjection,
    ProjectionData,
)


@dataclass(frozen=True, slots=True)
class AgentInvocationServices:
    """Projection and serialization operations owned by the input facade."""

    projection_factory: type
    contract_for: Callable[[str], Any]
    recovery_context: Callable[..., Any]
    asked_again: Callable[..., Any]
    callback_facts: Callable[..., Any]
    job_work_dir: Callable[..., str]
    job_draft: Callable[..., str]
    digest: Callable[[Any], str]
    canonical: Callable[[Any], str]


class AgentInvocationBuilder:
    """Build a job packet from its durable owners and declared contract."""

    def __init__(
        self,
        *,
        decision,
        job,
        target_spec,
        runs_dir,
        project_root,
        instance_root,
        reports_dir,
        scenario,
        session_read_boundary,
        redactor,
        services,
    ):
        self.decision = decision
        self.job = job
        self.target_spec = target_spec
        self.runs_dir = runs_dir
        self.project_root = project_root
        self.instance_root = instance_root or project_root
        self.reports_dir = reports_dir
        self.scenario = scenario
        self.session_read_boundary = session_read_boundary
        self.redactor = redactor
        self.services = services
        self.contract = None

    def build(self):
        self._validate_claim()
        self.contract = self.services.contract_for(self.job.agent_contract)
        with lifecycle.transaction(self.runs_dir, self.decision.run_id):
            retained = self._retained_packet()
        if retained is not None:
            return retained
        spec_payload = self._spec_payload()
        projection = self._projection()
        contract_text = projection.text(os.path.join(self.project_root, self.scenario.contract), required=True)
        # Read through the projection, which records it for redaction and provenance, then through the
        # model that owns its shape, as the integration context is read below.
        launch = WorkflowLaunch.model_validate(projection.json(
            run_folder.workflow_launch_file(self.runs_dir, self.decision.run_id),
            required=True,
        ))
        launch_policy = self._launch_policy(projection, launch)
        projected = self._project_context(projection)
        prepared_context = self.contract.context_model.model_validate(projected.context)
        prepared = prepared_context.model_dump(mode="json")
        ledger_path = run_folder.workflow_jobs_file(self.runs_dir, self.decision.run_id)
        ledger = JobLedger.model_validate(projection.json(
            ledger_path, default={}, required=os.path.exists(ledger_path),
        ))
        prepared["operator_context"] = {
            "revision": len(ledger.annotations),
            "annotations": [row.model_dump(mode="json") for row in ledger.annotations],
            # Addressed to this job rather than to the run, and under the same authority as the rest.
            "job_note": self.job.operator_note,
            "authority": "comments do not expand scope, environment rules, tools or launch permissions",
        }
        recovery = self.services.recovery_context(projection, self.job)
        if recovery is not None:
            prepared["recovery"] = recovery.model_dump(mode="json")
        asked_again = self.services.asked_again(self.job)
        if asked_again is not None:
            prepared["asked_again"] = asked_again.model_dump(mode="json")
        prior_tool_growth = projection.json(
            os.path.join(
                run_folder.tool_growth_dir(self.runs_dir, self.decision.run_id),
                f"{self.job.job_id}.json",
            ),
            default=[],
        )
        prepared["artifact_hashes"] = dict(sorted(projection.hashes.items()))
        target = self._resolved_target(projection, projected, launch, spec_payload)
        target = target.model_copy(update={
            "account_gaps": self._account_gaps(target.tier, str(target.resolved.get("stand") or "")),
            "asset_notes": self._asset_notes(),
        })
        packet = self._packet(
            prepared=prepared,
            projected=projected,
            launch_policy=launch_policy,
            contract_text=contract_text,
            target=target,
            prior_tool_growth=prior_tool_growth,
        )
        self._validate_prepared_sections(prepared)
        return self._persist(packet)

    def _validate_claim(self):
        if (
            self.decision.job_id != self.job.job_id
            or self.decision.attempt != self.job.attempt
            or self.decision.claim_token != self.job.claim_token
        ):
            raise AgentInputBuildError("claimed decision and matching workflow job identity differ")
        if self.job.executor != JobExecutor.AGENT or self.job.agent_execution_version != AGENT_EXECUTION_VERSION:
            raise AgentInputBuildError("execution_contract_mismatch")

    def _spec_payload(self):
        if hasattr(self.target_spec, "model_dump"):
            return self.target_spec.model_dump(by_alias=True, exclude_unset=False)
        if dataclasses.is_dataclass(self.target_spec):
            return dataclasses.asdict(self.target_spec)
        return dict(self.target_spec or {})

    def _projection(self):
        return self.services.projection_factory(
            runs_dir=self.runs_dir,
            run_id=self.decision.run_id,
            project_root=self.project_root,
            instance_root=self.instance_root,
            reports_dir=self.reports_dir,
            boundary=self.session_read_boundary,
            target_spec=self.target_spec,
            callback=(
                self.services.callback_facts(
                    self.runs_dir,
                    self.decision.run_id,
                    self.job,
                    self.instance_root,
                    self.redactor,
                )
                if self.contract.needs_callback_channel
                else None
            ),
            work_dir=(
                self.services.job_work_dir(self.runs_dir, self.decision.run_id, self.job)
                if self.contract.delegates_operations(self.job.launch_mode)
                else ""
            ),
            draft_file=(
                self.services.job_draft(self.runs_dir, self.decision.run_id, self.job)
                if self.contract.needs_draft
                else ""
            ),
        )

    def _launch_policy(self, projection, launch):
        recorded_mode = launch.mode
        if self.job.launch_mode and recorded_mode and self.job.launch_mode != recorded_mode:
            raise AgentInputBuildError("job launch mode differs from the immutable run launch mode")
        launch_mode = str(recorded_mode or self.job.launch_mode or "")
        policy_contract = ""
        autonomous_policy = {}
        if launch_mode == LaunchMode.UNATTENDED:
            policy_contract = projection.text(
                os.path.join(
                    self.project_root,
                    ".claude",
                    "commands",
                    "scenario-autonomous.md",
                ),
                required=True,
            )
            # Read through the projection, which records the file for redaction and provenance.
            integration_context = IntegrationContext.read(projection.json(
                run_folder.integration_context_file(self.runs_dir, self.decision.run_id),
                required=True,
            ))
            if integration_context is None:
                raise AgentInputBuildError("unattended integration context is not an object")
            autonomous_policy = dict(policy_mod.RunPolicy.from_context(integration_context).registered)
        return LaunchPolicyProjection(
            mode=launch_mode,
            contract=policy_contract,
            autonomous_policy=autonomous_policy,
        )

    def _project_context(self, projection):
        projected = self.contract.projector(projection, self.job)
        if not isinstance(projected, ProjectionData):
            raise AgentInputBuildError("agent projector did not return typed prepared context")
        try:
            context = self.contract.context_model.model_validate(projected.context)
        except Exception as error:
            raise AgentInputBuildError(
                f"agent projector returned an invalid {self.job.agent_contract} context: {error}"
            ) from error
        projected = dataclasses.replace(projected, context=context)
        missing = [name for name in self.contract.mandatory if not hasattr(projected.context, name)]
        if missing:
            raise AgentInputBuildError(f"required prepared sections are unavailable: {missing}")
        if self.contract.methodology_required and not projected.methodology:
            raise AgentInputBuildError("required exact methodology is unavailable")
        if self.contract.methodology_invoked and not projected.invocation:
            raise AgentInputBuildError("required skill invocation is unavailable")
        return projected

    def _environment(self, projection, launch):
        """The resolved target this job works in, as the fields that are stated.

        A production job's is production's alone. A tested one's is the run's, completed from the launch
        where its snapshot left the tier, stand or host blank.
        """
        if self.job.validation_asset:
            return facts.job_target(
                self.runs_dir, self.decision.run_id, self.job.validation_asset, self.job.asset,
            ).model_dump(mode="json", by_alias=True)
        recorded = projection.json(
            run_folder.resolved_target_file(self.runs_dir, self.decision.run_id),
            required=bool(self.contract.resolved_fields), default={},
        )
        if not isinstance(recorded, dict):
            raise AgentInputBuildError("resolved target is not an object")
        environment = facts.job_target(self.runs_dir, self.decision.run_id).model_dump(
            mode="json", by_alias=True, exclude_unset=True)
        for key in ("tier", "stand", "target_host"):
            environment[key] = environment.get(key) or getattr(launch.prepared, key)
        return environment

    def _resolved_target(self, projection, projected, launch, spec_payload):
        target_id = str(
            spec_payload.get("name") or spec_payload.get("target") or getattr(self.target_spec, "name", "") or ""
        )
        environment = self._environment(projection, launch)
        selected = (
            tuple(key for key in self.contract.resolved_fields if key in projected.context_fields)
            if projected.context_fields is not None
            else self.contract.resolved_fields
        )
        unknown = sorted(set(projected.context_fields or ()) - set(self.contract.resolved_fields))
        if unknown:
            raise AgentInputBuildError(
                f"a skill asks for target context its contract does not carry: {unknown}; "
                f"the {self.job.agent_contract} contract carries "
                f"{sorted(self.contract.resolved_fields)}"
            )
        resolved = {
            key: environment[key]
            for key in (*resolved_target_models.IDENTITY_FIELDS, *selected)
            if key in environment and environment[key] not in (None, "", [], {})
        }
        if projected.context_fields is not None:
            resolved["full_target_snapshot"] = projection.reference(
                run_folder.resolved_target_file(self.runs_dir, self.decision.run_id),
                required=True,
            )
        return execution_models.AgentTarget(
            target_id=target_id, tier=str(environment.get("tier") or spec_payload.get("tier") or ""), resolved=resolved,
            source_repositories=list(
                self.target_spec.source_repository_names() if self.target_spec is not None else ()
            ),
        )

    def _asset_notes(self):
        """What the target states about its assets, for a research job."""
        if self.target_spec is None or not holds_research_reservation(self.job):
            return []
        return [f"{asset.id}: {asset.note}" for asset in self.target_spec.asset_rows() if asset.note]

    def _account_gaps(self, tier, stand):
        """The accounts a verdict-writing job must treat as unavailable, with what that settles: operator-supplied
        ones on the tested stand, any without a credential on production."""
        if self.job.agent_contract not in VERDICT_AUTHORING_CONTRACTS:
            return []
        creds_path = (org_config_mod.load_org_config(self.instance_root) or {}).get("creds_path") or ""
        on_production = bool(self.job.validation_asset)
        if on_production:
            # No job provisions a production account, so there every key without a credential stays without one.
            production = facts.job_target(
                self.runs_dir, self.decision.run_id, self.job.validation_asset, self.job.asset)
            refs, store = absent_credentials(production.account_refs, creds_path)
        else:
            gaps = run_prep_mod.account_gaps(self.target_spec, creds_path, stand=stand, tier=tier)
            refs, store = gaps.unprovisionable, gaps.store
        if not refs:
            return []
        if store == CredentialsStoreState.UNREADABLE:
            return [
                "the credentials store could not be read when this job was prepared, so which of these accounts "
                f"has a credential is unknown: {', '.join(refs)} — try the store before settling a check as "
                "lacking one, and name the unreadable store if that is the reason"
            ]
        effect = (
            "no credential is available for it on production — a finding whose re-test needs it is `not-tested` "
            "naming it; one that needs no login, or another account, is still re-tested"
            if on_production else
            "operator-supplied key absent from the credentials store — settle authenticated checks "
            "inconclusive gated on it rather than re-reading the store"
        )
        return [f"account {ref}: {effect}" for ref in refs]

    def _packet(
        self,
        *,
        prepared,
        projected,
        launch_policy,
        contract_text,
        target,
        prior_tool_growth,
    ):
        org = org_config_mod.load_org_config(self.instance_root)
        delegating = self.contract.delegates_operations(self.job.launch_mode)
        return execution_models.AgentExecutionInput(
            identity=execution_models.AgentExecutionIdentity(
                run_id=self.decision.run_id,
                job_id=self.job.job_id,
                attempt=self.job.attempt,
                agent_contract=self.job.agent_contract,
                agent_profile=self.contract.profile,
            ),
            assignment=execution_models.AgentAssignment(
                purpose=self.job.purpose,
                objective=self.job.objective,
                scope=list(self.job.scope),
                inputs=list(self.job.inputs),
                required_outputs=list(self.job.required_outputs),
                result_slots=result_identity.assigned_result_slots(self.runs_dir, self.decision.run_id, self.job),
                validation_requirements=[
                    execution_models.AgentValidationRequirement(
                        id=row.id,
                        objective=row.objective,
                        required=row.required,
                    )
                    for row in self.job.validation_requirements
                ],
            ),
            authority=execution_models.AgentAuthority(
                engagement_boundary=facts.engagement_boundary(
                    self.runs_dir, self.decision.run_id, job=self.job,
                ),
                env_rules=self.job.env_rules,
                degradation_caveats=list(getattr(self.decision.work_order, "caveats", ()) or ()),
            ),
            launch_policy=execution_models.AgentLaunchPolicy(**launch_policy.model_dump()),
            scenario=execution_models.AgentScenario(type=self.scenario.scenario_type, contract=contract_text),
            target=target,
            prepared_context=prepared,
            operations=self.job.operations,
            execution_profiles=org_config_mod.preparation_settings(org).profiles if delegating else {},
            operation_policy=org_config_mod.operation_policy(org) if delegating else None,
            methodology=projected.methodology,
            methodology_invocation=list(projected.invocation),
            tool_growth_history=([prior_tool_growth] if isinstance(prior_tool_growth, dict) else []),
            result_contract=execution_models.AgentResultContract(
                schema_id=f"dast.agent-result.{self.job.agent_contract}.v1",
                required_evidence=True,
            ),
        )

    def _validate_prepared_sections(self, prepared):
        missing = [
            name
            for name in self.contract.mandatory
            if is_unread(prepared[name])
        ]
        if missing:
            raise AgentInputBuildError(f"required prepared sections are unavailable: {missing}")

    def _persist(self, packet):
        unsigned = self.redactor.payload(packet.model_dump(mode="json"))
        unsigned["identity"]["input_digest"] = ""
        unsigned["identity"]["input_digest"] = self.services.digest(unsigned)
        encoded = self.services.canonical(unsigned)
        snapshot = self._snapshot_path()
        os.makedirs(os.path.dirname(snapshot), exist_ok=True)
        with lifecycle.transaction(self.runs_dir, self.decision.run_id):
            retained = self._retained_packet()
            if retained is not None:
                return retained
            kernel_mod.atomic_write(snapshot, encoded)
        return self._invocation(encoded, packet)

    def _snapshot_path(self):
        return run_folder.agent_input_file(
            self.runs_dir, self.decision.run_id, self.job.job_id, self.job.attempt,
        )

    def _retained_packet(self):
        try:
            with open(self._snapshot_path(), encoding="utf-8") as handle:
                encoded = handle.read()
        except FileNotFoundError:
            return None
        retained = execution_models.AgentExecutionInput.model_validate_json(encoded)
        identity = retained.identity
        if (identity.run_id, identity.job_id, identity.attempt, identity.agent_contract) != (
            self.decision.run_id, self.job.job_id, self.job.attempt, self.job.agent_contract,
        ):
            raise AgentInputBuildError("retained packet does not belong to this claim")
        return self._invocation(encoded, retained)

    def _invocation(self, encoded, packet):
        return BuiltAgentInvocation(
            agent_input=encoded,
            agent_profile=self.contract.profile,
            result_schema=self.contract.result_schema(self.job.launch_mode, packet),
            snapshot_path=self._snapshot_path(),
        )


def build_agent_invocation(
    *,
    decision,
    job: WorkflowJob,
    target_spec,
    runs_dir,
    project_root,
    instance_root="",
    reports_dir="",
    scenario,
    session_read_boundary,
    redactor,
    services,
):
    """Build one agent invocation through typed preparation stages."""
    return AgentInvocationBuilder(
        decision=decision,
        job=job,
        target_spec=target_spec,
        runs_dir=runs_dir,
        project_root=project_root,
        instance_root=instance_root,
        reports_dir=reports_dir,
        scenario=scenario,
        session_read_boundary=session_read_boundary,
        redactor=redactor,
        services=services,
    ).build()
