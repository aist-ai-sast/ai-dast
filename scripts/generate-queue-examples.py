#!/usr/bin/env python3
"""Render example v2 queue answers for every autonomously launchable target.

The examples are produced by the engine itself — a throwaway run is armed from each target's own
spec, a queue is populated across the statuses a run passes through, and the payloads are read back
through `gateway.queue_service`, the same path an integrator's request takes. So an example cannot
describe a response this engine does not produce, and regenerating is how they stay true.

Written to `contracts/examples/queue/`. Run it after changing anything the queue publishes:

    python3 scripts/generate-queue-examples.py
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import json
import os
import sys
import tempfile
from enum import StrEnum
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = REPOSITORY / "contracts" / "examples" / "queue"

# The engine's own vocabularies are used in the tables below, which are built at import, so the
# package has to be importable before them rather than only inside `generate()`.
sys.path.insert(0, str(REPOSITORY / "dast" / "engine"))

from dastlib.domain.agent_execution_models import AgentOutcome  # noqa: E402
from dastlib.domain.plan_models import PlanRowOrigin, PlanRowStatus, RunType  # noqa: E402
from dastlib.domain.run_phases import RunPhase  # noqa: E402
from dastlib.domain.target_context_models import EnvRules  # noqa: E402
from dastlib.domain.workflow_models import (  # noqa: E402
    AgentContractName,
    DerivedQueueName,
    JobPurpose,
    RequiredOutput,
    ScopePublication,
)
from dastlib.integration_contract import DastRunState  # noqa: E402
from dastlib.workflow import run_operations  # noqa: E402

#: The caller every example is rendered for: an integrator holding every queue capability, so the
#: examples show the full affordance set. A caller granted less is served a subset — the descriptor
#: it receives reports which, and its rows carry only the actions those capabilities cover.
EXAMPLE_CAPABILITIES = ("queue:read", "queue:control", "run:annotate")


class MomentName(StrEnum):
    """Which point of a run an example is rendered at. `_populate` fills the queue per member."""

    PLAN = "plan"
    DEPTH = "depth"
    DEPTH_HELD = "depth-held"
    VERIFY = "verify"
    PROD_VALIDATION = "prod-validation"
    AUDIT = "audit"
    FINISHED = "finished"


@dataclasses.dataclass(frozen=True)
class Moment:
    """One point of a run the queue is shown at: where the run is, and what state it is in."""

    phase: RunPhase
    name: MomentName
    summary: str
    #: The run's own lifecycle at this moment. A terminal one is read-only: the example shows the
    #: rendering a consumer owes a pipeline somebody opens after it finished.
    lifecycle: DastRunState = DastRunState.RUNNING

    def __post_init__(self):
        """Refuse a moment whose name is not a member, which every branch below dispatches on."""
        object.__setattr__(self, "name", MomentName(self.name))


#: Each target's example is rendered at one moment of a run, so the set as a whole shows a queue
#: early, mid-depth, at verification, at production cross-validation, at audit and once the run is
#: over. Every example still carries work in several statuses, because a real queue always does.
MOMENTS = (
    Moment(RunPhase.PLAN, MomentName.PLAN, "The plan is built and nothing has been handed out yet."),
    Moment(RunPhase.DEPTH, MomentName.DEPTH,
           "Checks are running; one agent-authored lead is waiting for the research environment."),
    Moment(RunPhase.DEPTH, MomentName.DEPTH_HELD,
           "An operator has paused the queue while a check is still running."),
    Moment(RunPhase.VERIFY, MomentName.VERIFY,
           "Checks have settled and verifications of their findings are queued."),
    Moment(RunPhase.PROD_VALIDATION, MomentName.PROD_VALIDATION,
           "A confirmed finding is being re-tested against production."),
    Moment(RunPhase.AUDIT, MomentName.AUDIT, "Reporting work is queued; the investigation is done."),
    Moment(RunPhase.TEARDOWN, MomentName.FINISHED,
           "The run is over. Its queue is the record of what it covered and what it did not, and "
           "the only control left is the pause an operator can still release.",
           lifecycle=DastRunState.SUCCEEDED),
)

#: Job ids `_populate` creates. `ADDRESSED_ITEM` is named outside it as well — by the item read
#: and by the refusal cases — so none of them may name a row the run never created.
ADDRESSED_ITEM = "research-headers"
VERIFY_JOB = "verify-finding-7"
#: The settled research job every agent-authored lead in these examples was found while working.
LEADS_FOUND_BY = "research-surface"

#: The one verdict the derived work in these examples is raised from, named here because the
#: verdict, its decision and the jobs that point at it must all name the same result.
VERDICT_ITEM = "Cross-tenant read of orders through the export endpoint"


def _engine_pins(runtime: Path) -> dict[str, str]:
    return {
        "DAST_PROJ": str(REPOSITORY),
        "DAST_HIST": str(runtime),
        "DAST_DB": str(runtime / "history.db"),
        "DAST_REPORTS": str(runtime / "reports"),
        "DAST_OPERATOR_WORKSPACE": str(runtime / "operator-workspace"),
        "DAST_ORG_CONFIG": str(REPOSITORY / "dast" / "config" / "org.yaml"),
    }


def _autonomous_targets(runtime):
    """Every target an integrator may launch without anyone present, with its launch capability."""
    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios import registry as scenarios_registry

    names = targets_mod.list_target_names(runtime.layout.target_specs_dir)
    specs = [runtime.load_spec(name) for name in names]
    catalog, refused = targets_mod.build_target_catalog(
        [spec for spec in specs if spec is not None],
        allowed_target_ids=set(names),
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
    )
    for refusal in refused:
        print(f"target left out of the catalog: {refusal}", file=sys.stderr)
    wires = [item.to_wire() for item in catalog]
    return [wire for wire in wires if wire["autonomous_ready"]]


def _write_run_state(runs_dir: Path, run_id: str, *, phase: str, lifecycle: DastRunState):
    """The run's state file, written where the engine resolves it and with one key set.

    One writer, because the arming pass and the moment's lifecycle both write this file: a second
    hand-built path, or a second key set, is how one of them starts erasing the other's facts.
    """
    from dastlib import kernel as kernel_mod, run_folder
    from dastlib.domain.plan_models import RunState

    state = RunState(run_id=run_id, phase=phase, lifecycle=lifecycle)
    kernel_mod.jdump(run_folder.run_state_file(str(runs_dir), run_id),
                     state.model_dump(mode="json", exclude_unset=True))


def _spec_facts(runtime, target_id):
    """This target's spec, the stand and environment it resolves, and the floor it plans there.

    The environment comes from the spec's own `resolve_environment` and the floor from its scenario's
    `declared_floor`, so an example is rendered against the addresses the engine would use — each asset's
    own, path included — rather than against ones this script worked out for itself.
    """
    from dastlib.scenarios import registry as scenarios_registry

    spec = runtime.load_spec(target_id)
    stands = spec.scannable_stand_ids(spec.default_tier())
    stand = stands[0] if stands else ""
    environment = spec.resolve_environment(stand)
    if not environment.addresses and not environment.extra_hosts:
        # A target whose default tier names no reachable host still gets an example; the queue this
        # renders is synthetic, and every row in it needs one asset to be about.
        environment = dataclasses.replace(environment, extra_hosts=(f"https://{target_id}.example",))
    scenario = scenarios_registry.scenario_for(spec)
    rows = [planned for planned in scenario.declared_floor(spec, environment=environment)
            if planned.row.id and planned.row.skill]
    return spec, stand, environment, rows[:3]



def _arm(runs_dir: Path, run_id: str, *, runtime, spec, stand: str, environment, phase: str, rows):
    """Write the facts a run carries by the time its queue is worth reading.

    Not `dast snapshot` and `dast plan-build`: those arm a run against a reachable target, and this
    renders a queue at a moment of its own choosing with no target to reach. Everything they write
    that can be produced without reaching one is produced by its own owner here — the `run_folder`
    resolvers, `CheckPlan`, `resolved_target_payload` and the scenario registry — so an example is
    never rendered over a run folder the engine would refuse or disagree with.
    """
    from dastlib import kernel as kernel_mod, run_folder
    from dastlib.domain.plan_models import CheckPlan, PlanRow
    from dastlib.run import plan_values as plan_values_mod, resolved_target as resolved_target_mod
    from dastlib.scenarios import registry as scenarios_registry

    runs, host, tier = str(runs_dir), environment.host, environment.tier
    kernel_mod.jdump(run_folder.workflow_launch_spec_file(runs, run_id), {
        "name": spec.name,
        "scenario_type": scenarios_registry.scenario_type_for(spec.to_dict()),
        "component_type": spec.component_type,
    })
    _write_run_state(runs_dir, run_id, phase=phase, lifecycle=DastRunState.RUNNING)
    plan = CheckPlan(
        run_id=run_id, target_name=spec.name, target_host=host, tier=tier,
        floor=[
            PlanRow(id=planned.id, item=planned.row.scope or "", target=planned.address or host,
                    skill=planned.row.skill, status=PlanRowStatus.PENDING, **{"from": PlanRowOrigin.REQUIRED})
            for planned in rows
        ],
    )
    kernel_mod.jdump(run_folder.check_plan_file(runs, run_id),
                     plan.model_dump(mode="json", by_alias=True, exclude_unset=True))
    # The armed surface is stated here rather than copied from the spec: this run's work is the
    # synthetic queue `_populate` adds, and the engine validates every job against what is armed —
    # a target's real ceiling and its real environment list would refuse jobs the example is made
    # of. The host, tier and rules in it are the ones the spec's own resolver answered.
    kernel_mod.jdump(run_folder.armed_target_spec_file(runs, run_id), {
        "checks": {"max_per_run": 50},
        "environments": {"default_tier": tier, tier: {
            "host": host, "rules": str(environment.block.get("rules") or EnvRules.FULL),
        }},
    })
    kernel_mod.jdump(run_folder.resolved_target_file(runs, run_id),
                     resolved_target_mod.resolved_target_payload(
                         spec.name, run_id, stand, load_spec=runtime.load_spec,
                         run_type=RunType.DEEP, tier=tier, scope_hosts=(host,),
                         env_rules=str(environment.block.get("rules", "")),
                     ))
    # Bound by plan-build's own owner, from the resolved target above: every agent-authored lead the
    # queue holds is admitted against these, as a real run's is.
    plan_values_mod.bind_plan_values(runs, run_id, runtime.layout, spec)


def _populate(store, run_id, *, host, moment, rows):
    """Put work in the queue at the statuses this moment of a run would hold.

    One builder per thing a moment adds, so a new moment is a line in this table rather than a
    seventh branch inside one function.
    """
    name = moment.name
    skill = rows[0].row.skill if rows else "idor"
    _add_settled_work(store, run_id, host=host)
    if name in (MomentName.DEPTH, MomentName.DEPTH_HELD):
        _add_depth_leads(store, run_id, host=host, skill=skill)
    if name in (MomentName.VERIFY, MomentName.PROD_VALIDATION, MomentName.AUDIT,
                MomentName.FINISHED):
        _add_verdict_arc(store, run_id, host=host, skill=skill)
    if name in (MomentName.DEPTH_HELD, MomentName.FINISHED):
        _add_operator_pause(store, run_id)
    _add_derived_work(store, run_id, host=host, name=name)


def _add_settled_work(store, run_id, *, host):
    """Work this run has already settled.

    Every example carries the statuses a reader must render: one answered, one that failed, one
    withdrawn and one offered to the next run.
    """
    from dastlib.domain.queue_control_models import QueueAction
    from dastlib.domain.workflow_models import WorkflowJob

    for job_id, objective, inputs in (
        (LEADS_FOUND_BY, "Map the authenticated surface this run will work from",
         ["recon-sitemap", "recon-openapi"]),
        ("research-auth-flow", "Record how the login flow issues and refreshes its session",
         ["recon-login-form"]),
        ("research-headers", "Collect the response headers every endpoint returns",
         ["recon-sitemap"]),
        ("research-exports", "List the export endpoints and what each one accepts",
         ["recon-openapi"]),
    ):
        store.add_job(run_id, WorkflowJob(
            job_id=job_id, agent_contract=AgentContractName.RESEARCH, agent_execution_version=1,
            objective=objective, phase=RunPhase.DEPTH, scope=[host], inputs=inputs,
            operator_note=("Use the read-only account; the stand shares it with the partner tenant"
                           if job_id == LEADS_FOUND_BY else ""),
        ))
    answered = store.claim(run_id, "host-runner", job_id=LEADS_FOUND_BY)
    with store.held_claim(run_id, answered.job_id, answered.claim_token, attempt=answered.attempt):
        store.complete(run_id, answered.job_id, answered.claim_token, {"outcome": AgentOutcome.COMPLETED})
    lost = store.claim(run_id, "host-runner", job_id="research-auth-flow")
    store.fail(run_id, lost.job_id, lost.claim_token, {"outcome": AgentOutcome.FAILED})
    for job_id, action, reason in (
        (ADDRESSED_ITEM, QueueAction.CANCEL, "Already covered by the floor rows for this asset"),
        ("research-exports", QueueAction.DELAY, "Continue in the next run against this target"),
    ):
        store.control_queue(run_id, {
            "action": action, "item_id": job_id, "request_id": f"{action}-{job_id}",
            "expected_revision": store.ledger(run_id).revision, "reason": reason,
        }, actor="operator:on-call")


def _lead(store, *, objective, skill, host, item):
    """One agent-authored lead, built as a result's proposal is: the engine's shape and derived id."""
    from dastlib.workflow import agent_check_admission

    return agent_check_admission.proposed_check(
        store, parent_job_id=LEADS_FOUND_BY, objective=objective, skill=skill, scope=[host], inputs=[item],
    )


def _add_depth_leads(store, run_id, *, host, skill):
    """The three states an agent-authored lead reaches: claimed, admitted-unclaimed and refused."""
    lead = _lead(store, objective="Probe the tenant boundary an earlier response hinted at",
                 skill=skill, host=host, item="recon-endpoint-12")
    # A second admitted lead, left unclaimed: an operator can still steer an agent-authored
    # check, so this row publishes the full edit form.
    queued = _lead(store, objective="Check whether the session survives the tenant switch the same "
                   "response hinted at", skill=skill, host=host, item="recon-endpoint-12")
    store.add_scope_relations_and_jobs(
        run_id, ScopePublication(jobs=tuple(store.prepare_proposal(run_id, row) for row in (lead, queued))),
    )
    store.admit_waiting_questions(run_id)
    refused = _lead(store, objective="Follow the same boundary into a second service",
                    skill="no-such-check", host=host, item="recon-endpoint-19")
    store.add_scope_relations_and_jobs(
        run_id, ScopePublication(rejected=(store.prepare_proposal(run_id, refused),)),
    )
    held = store.claim(run_id, "host-runner", job_id=lead.job_id)
    del held


def _add_verdict_arc(store, run_id, *, host, skill):
    """The check that recorded this run's verdict, settled.

    A reader sees the whole arc on the page: what this work found, and what the work raised from
    it is doing with the finding. The job is added first because the verdict's registered source
    is this job's own origin.
    """
    check = store.add_job(run_id, _lead(
        store, objective=f"Probe the {skill} surface across tenants", skill=skill, host=host, item=VERDICT_ITEM,
    ))
    _record_verdict(store, run_id, host=host, skill=skill, check_id=check.job_id)
    answered = store.claim(run_id, "host-runner", job_id=check.job_id)
    with store.held_claim(run_id, answered.job_id, answered.claim_token, attempt=answered.attempt):
        store.complete(run_id, answered.job_id, answered.claim_token, {"outcome": AgentOutcome.COMPLETED})


def _add_operator_pause(store, run_id):
    """The hold an operator put on the queue, which is the one control a finished run still offers."""
    from dastlib.domain.queue_control_models import QueueAction

    store.control_queue(run_id, {
        "action": QueueAction.PAUSE, "request_id": "operator-pause-1",
        "expected_revision": store.ledger(run_id).revision,
        "reason": "Holding the queue while the stand is redeployed",
    }, actor="operator:on-call")


def _add_derived_work(store, run_id, *, host, name):
    """The work each queue raises from a recorded verdict, as far as this moment has got."""
    from dastlib.domain.workflow_models import WorkflowJob

    if name in (MomentName.VERIFY, MomentName.PROD_VALIDATION, MomentName.AUDIT):
        store.add_job(run_id, WorkflowJob(
            job_id=VERIFY_JOB, agent_contract=AgentContractName.VERIFY, agent_execution_version=1,
            purpose=JobPurpose.VALIDATE, queue_name=DerivedQueueName.VERIFY, queue_item=VERDICT_ITEM,
            phase=RunPhase.VERIFY,
            scope=[host], inputs=[VERDICT_ITEM], required_outputs=[RequiredOutput.VERIFICATION_INPUTS],
            objective="Challenge the stored finding before it is reported",
        ))
    if name in (MomentName.PROD_VALIDATION, MomentName.AUDIT):
        store.add_job(run_id, WorkflowJob(
            job_id="prodval-finding-7", agent_contract=AgentContractName.PRODVAL, agent_execution_version=1,
            purpose=JobPurpose.VALIDATE, queue_name=DerivedQueueName.PRODVAL, queue_item=VERDICT_ITEM,
            validation_asset=host.replace("qa", "prod"), phase=RunPhase.PROD_VALIDATION, scope=[host],
            inputs=[VERDICT_ITEM],
            objective="Re-test the confirmed finding against production under controlled write",
        ))
    if name == MomentName.AUDIT:
        store.add_job(run_id, WorkflowJob(
            job_id="report-finding-7", agent_contract=AgentContractName.REPORT, agent_execution_version=1,
            purpose=JobPurpose.REPORT, queue_name=DerivedQueueName.REPORT, queue_item=VERDICT_ITEM,
            phase=RunPhase.AUDIT,
            scope=[host], inputs=[VERDICT_ITEM], required_outputs=[RequiredOutput.TRACKER_RECORD_INPUTS],
            objective="Write the finding up for the integrator report",
        ))


def _record_verdict(store, run_id, *, host, skill, check_id):
    """The verdict the derived work in `_populate` is raised from, and what its recorder concluded.

    Published through `record_check`, the owner the dispatcher and the CLI both record through, so
    the rendered example carries the verdict identity, publication and history a real run's does
    rather than the subset a hand-written artifact would.
    """
    from dastlib.domain.analysis_models import DecisionFlowStep, DecisionTrace
    from dastlib.domain.check_result_models import RecordedCheckResult, VerdictStatus
    from dastlib.findings import check_publication
    from dastlib.secret_scrub import ProjectRedactor

    check_publication.record_check(
        store.runs_dir, run_id,
        RecordedCheckResult(
            target=host, item=VERDICT_ITEM, status=VerdictStatus.VULN, check_id=check_id,
            hypothesis=f"the {skill} surface resolves an id without checking the caller's tenant",
            reasoning="Reproduced with the two accounts this run provisioned.",
            evidence_seqs="412,415",
        ),
        redactor=ProjectRedactor((), ()),
        decision=DecisionTrace(
            verdict=VerdictStatus.VULN,
            summary="Tenant A read tenant B's order in full through the export endpoint.",
            conclusion="Confirmed cross-tenant read; the export resolves the id before the tenant.",
            flow=[DecisionFlowStep(seq=412, why="the export answered 200 for another tenant's order")],
            origin="authored",
        ),
    )


def _register_caller(runtime, target_id):
    from dastlib.gateway import integrators as integrators_mod

    connection = runtime.open_connection()
    try:
        public_id, _secret = integrators_mod.register(
            connection, name="aist", cidrs=["127.0.0.1/32"], targets=[target_id],
            policy=dict(integrators_mod.DEFAULT_POLICY), expires_at=None,
            now="2026-10-23T00:00:00Z", capabilities=list(EXAMPLE_CAPABILITIES),
        )
        integrator = integrators_mod.get_by_public_id(connection, public_id)
    finally:
        connection.close()
    return integrator


def _launch_example(target):
    """What a caller sends to start this target, and what it is answered."""
    from dastlib.integration_contract import CONTRACT_VERSION, DastStartAccepted

    request = {
        "contract_version": CONTRACT_VERSION,
        "idempotency_key": f"aist-{target['id']}-2026-10-23-01",
        "correlation_id": f"aist-pipeline-{target['id']}-4821",
        "target_id": target["id"],
        "capability_revision": target["capability_revision"],
        "parameters": dict(target["defaults"]),
    }
    if "repository-trigger" in target["launch_requirements"] and target["repository_keys"]:
        request["trigger"] = {
            "repository_key": target["repository_keys"][0],
            "type": "GIT_BRANCH",
            "ref": "master",
        }
    else:
        request["trigger"] = None
    accepted = DastStartAccepted(
        run_id=f"2026-10-23_{target['id']}_autonomous",
        correlation_id=request["correlation_id"],
    )
    return {"request": request, "response_202": accepted.to_wire()}


def _editable_rows(page, field=""):
    """Rows whose published affordances include an edit, optionally one that takes `field`.

    Each is returned with the set of fields its edit accepts, so a case picks its subject from what
    this page actually offers instead of a hard-coded id — including, for `field_not_offered`, a row
    that will refuse the key. A case sent to a row named by id instead publishes whatever refusal
    that row happens to answer, under a name that says something else.
    """
    from dastlib.domain.queue_control_models import QueueAction

    rows = []
    for row in page.items:
        edit = next((entry for entry in row.actions if entry.name == str(QueueAction.EDIT)), None)
        if edit is None:
            continue
        writable = {column.name for column in edit.fields if not column.read_only}
        if not field or field in writable:
            rows.append((row, writable))
    return rows


@dataclasses.dataclass(frozen=True)
class Refusal:
    """One refusal an example publishes: what is sent, and the code it has to come back as.

    `code` and `field` are checked rather than described. A case that stops producing its refusal —
    because the row it was sent to changed, or because a guard did — fails the generator instead of
    quietly leaving a mislabelled answer in the published example.
    """

    name: str
    action: str
    item_id: str
    reason: str
    code: str
    #: The input the refusal names, where it names one. Two cases published under one code are told
    #: apart by this and nothing else, which is how a case lands on the wrong refusal unnoticed.
    field: str = ""
    changes: dict | None = None
    #: Revisions past the page's own, for the one case whose subject is a stale revision.
    ahead: int = 0

    def payload(self, revision):
        body = {"action": str(self.action), "item_id": self.item_id, "request_id": self.name,
                "reason": self.reason, "expected_revision": revision + self.ahead}
        return body if self.changes is None else {**body, "changes": self.changes}


def _refusal_cases(page, *, frozen):
    """The refusals this moment can produce, in the engine's own action and error vocabularies.

    A finished run offers no form at all, so the one refusal it publishes is what every mutation
    but releasing a pause now gets. A live run's field cases are each sent to a row this page says
    would accept that edit, and one with no such row on this page is not published for this moment.
    """
    from dastlib.domain.queue_control_models import QueueAction
    from dastlib.domain.queue_edit_fields import OBJECTIVE, OPERATOR_NOTE, SCOPE
    from dastlib.integration_contract import ContractErrorCode

    if frozen:
        return (
            Refusal(name="run_is_over", action=QueueAction.CANCEL, item_id=ADDRESSED_ITEM,
                    reason="Withdraw it after the fact", code=ContractErrorCode.QUEUE_CONFLICT),
        )
    editable = _editable_rows(page)
    bound = [row for row, writable in editable if OBJECTIVE.name not in writable]
    scoped = _editable_rows(page, SCOPE.name)
    # A stale revision is refused before the command reaches the row it names, so this case is the
    # one every moment can show, whatever its queue happens to hold.
    cases = [Refusal(
        name="stale_revision", action=QueueAction.EDIT,
        item_id=editable[0][0].item_id if editable else ADDRESSED_ITEM,
        ahead=5, reason="Re-word the question", code=ContractErrorCode.QUEUE_CONFLICT,
        field="expected_revision",
        changes={OPERATOR_NOTE.name: "Use the partner account"})]
    if bound:
        cases.append(Refusal(
            name="field_not_offered", action=QueueAction.EDIT, item_id=bound[0].item_id,
            reason="Re-word the question", code=ContractErrorCode.INVALID_REQUEST,
            field=OBJECTIVE.name,
            changes={OBJECTIVE.name: "Ask something else"}))
    if scoped:
        cases.append(Refusal(
            name="scope_outside_engagement", action=QueueAction.EDIT,
            item_id=scoped[0][0].item_id, reason="Point it elsewhere",
            code=ContractErrorCode.INVALID_REQUEST, field=SCOPE.name,
            changes={SCOPE.name: ["https://not-in-this-engagement.example"]}))
    return tuple(cases)


def _refusal_examples(runtime, integrator, run_id, page, *, frozen):
    """The refusals a consumer acts on, produced by the paths that raise them."""
    from dastlib.gateway import admission as admission_mod, queue_service
    from dastlib.integration_contract import QUEUE_ADDRESSES, DastContractError, queue_href

    examples = {}
    for case in _refusal_cases(page, frozen=frozen):
        payload = case.payload(page.revision)
        try:
            queue_service.control(runtime, integrator, run_id, payload)
        except DastContractError as error:
            if (error.code, error.field) != (case.code, case.field):
                raise RuntimeError(
                    f"{case.name} answered {error.code}/{error.field or '-'}, not the "
                    f"{case.code}/{case.field or '-'} it is published as"
                ) from error
            examples[case.name] = {
                "request": {"method": QUEUE_ADDRESSES[str(case.action)].method,
                            "href": queue_href(str(case.action), run_id=run_id,
                                               item_id=case.item_id),
                            "body": {key: value for key, value in payload.items()
                                     if key not in ("action", "item_id")}},
                "response": admission_mod.error_envelope(error, correlation_id=None).to_wire(),
            }
        else:
            raise RuntimeError(f"{case.name} was accepted; it is published as a refusal")
    return examples


def _read_page(runtime, integrator, run_id, item_id=""):
    """One queue read, as an integrator holding every capability is served it.

    Validated back into `QueuePage` so this script reads the page by name: it is published as the
    wire form, and what the example writes out is that same form dumped again.
    """
    from dastlib.domain.queue_control_models import QueuePage
    from dastlib.gateway import queue_service

    return QueuePage.model_validate(queue_service.query(
        runtime, integrator, run_id, offset=0, limit=100, status="", item_id=item_id,
        include_planned=True,
    ))


def _read_addressed(runtime, integrator, run_id):
    """The one-item read, refusing one that would be published without what it is published for.

    `history` is only populated for a read that names an item, which is the whole reason this
    second read is in the example.
    """
    addressed = _read_page(runtime, integrator, run_id, item_id=ADDRESSED_ITEM)
    if not addressed.items or not addressed.history:
        raise RuntimeError(
            f"the read of {ADDRESSED_ITEM} shows no row or no receipt; it is published as the "
            "example of an item read, which is where a consumer sees `history`"
        )
    return addressed


def _example(runtime, runs_dir, target, moment):
    from dastlib.gateway import queue_service
    from dastlib.secret_scrub import ProjectRedactor
    from dastlib.store.history_store import insert_integration_run

    target_id = target["id"]
    run_id = f"2026-10-23_{target_id}_autonomous"
    spec, stand, environment, rows = _spec_facts(runtime, target_id)
    host, tier = environment.host, environment.tier
    _arm(runs_dir, run_id, runtime=runtime, spec=spec, stand=stand, environment=environment,
         phase=moment.phase, rows=rows)

    integrator = _register_caller(runtime, target_id)
    connection = runtime.open_connection()
    try:
        insert_integration_run(
            connection, run_id, integrator_id=integrator.id,
            integrator_public_id=integrator.token_public_id, target=target_id, tier=tier,
            depth=RunType.DEEP, status=DastRunState.RUNNING, created_at="2026-10-23T00:00:00Z",
        )
        connection.commit()
    finally:
        connection.close()

    # The engine's own composition, judge of agent-authored work included. The run was never launched,
    # so there is no sealed launch for the store to hold its commands to.
    store = run_operations.workflow_store(
        runtime.layout, load_spec=runtime.load_spec, redactor=ProjectRedactor((), ()), validate_authority=False,
    )
    store.ensure_ledger(run_id)
    _populate(store, run_id, host=host, moment=moment, rows=rows)
    # The commands above are ones only a live run accepts, so the lifecycle this moment shows is
    # written once they have been applied — as a real run reaches it.
    _write_run_state(runs_dir, run_id, phase=moment.phase, lifecycle=moment.lifecycle)

    page = _read_page(runtime, integrator, run_id)
    addressed = _read_addressed(runtime, integrator, run_id)
    return {
        "target": {
            "id": target_id,
            "capability_revision": target["capability_revision"],
            "launch_requirements": target["launch_requirements"],
            "repository_keys": target["repository_keys"],
        },
        "moment": dataclasses.asdict(moment),
        "launch": _launch_example(target),
        "GET /integrations/v2/runs/{run_id}/queue/descriptor":
            queue_service.descriptor(runtime, integrator, run_id),
        "GET /integrations/v2/runs/{run_id}/queue": page.model_dump(mode="json"),
        "GET /integrations/v2/runs/{run_id}/queue/{item_id}": addressed.model_dump(mode="json"),
        "refusals": _refusal_examples(runtime, integrator, run_id, page,
                                      frozen=page.mutations_frozen),
    }


def _moment_named(name: str) -> Moment:
    """The one moment a caller asked for, refusing a name this generator does not render."""
    for candidate in MOMENTS:
        if candidate.name == MomentName(name):
            return candidate
    raise RuntimeError(f"no moment is rendered for {name}")


@contextlib.contextmanager
def _pinned_engine(runtime_dir: Path):
    """Point the engine at a throwaway tree, and put the environment back afterwards.

    The engine reads its locations from the environment, and this leaves none of them behind: a
    caller in a longer-lived process — a test, or anything that imports this module — would
    otherwise inherit paths into a directory that is deleted on the way out.
    """
    pins = _engine_pins(runtime_dir)
    previous = {name: os.environ.get(name) for name in pins}
    os.environ.update(pins)
    try:
        yield runtime_dir
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def generate(output: Path, *, moment: str = "", limit: int = 0) -> Path:
    """Render one example per autonomously launchable target.

    `moment` renders every target at that one moment instead of spreading the set across them, and
    `limit` stops after that many targets — the pair an author wants when iterating on one example
    rather than waiting for the whole set.
    """
    with tempfile.TemporaryDirectory(prefix="dast-queue-examples-") as temp_dir, _pinned_engine(
        Path(temp_dir)
    ) as runtime_dir:
        runs_dir = runtime_dir / "runs"
        runs_dir.mkdir()

        from dastlib.cli import composition
        from dastlib.integration_contract import CONTRACT_VERSION
        from dastlib.store.db_schema import apply_schema

        runtime = composition.resolve_runtime(dict(os.environ))
        connection = runtime.open_connection()
        try:
            apply_schema(connection, project_root=str(REPOSITORY))
            connection.commit()
        finally:
            connection.close()

        output.mkdir(parents=True, exist_ok=True)
        written = []
        targets = _autonomous_targets(runtime)
        if not targets:
            raise RuntimeError("no target is autonomously launchable: there is nothing to render")
        if limit < 0:
            raise RuntimeError(f"--limit counts targets, so {limit} renders nothing nameable")
        chosen = _moment_named(moment) if moment else None
        for index, target in enumerate(targets[:limit] if limit else targets):
            example = _example(runtime, runs_dir, target,
                               chosen or MOMENTS[index % len(MOMENTS)])
            path = output / f"{target['id']}.json"
            path.write_text(json.dumps(example, indent=2, sort_keys=False) + "\n", encoding="utf-8")
            served = example["GET /integrations/v2/runs/{run_id}/queue"]
            written.append((target["id"], example["moment"]["name"],
                            served["run_state"], served["counts"]))
        (output / "index.json").write_text(json.dumps({
            "contract_version": CONTRACT_VERSION,
            "generated_by": "scripts/generate-queue-examples.py",
            "capabilities_rendered_for": list(EXAMPLE_CAPABILITIES),
            "examples": [
                {"target": name, "moment": moment, "run_state": run_state, "counts": counts,
                 "file": f"{name}.json"}
                for name, moment, run_state, counts in written
            ],
        }, indent=2) + "\n", encoding="utf-8")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--moment", default="", choices=[str(name) for name in MomentName],
                        help="render every target at this moment instead of spreading the set")
    parser.add_argument("--limit", type=int, default=0,
                        help="stop after this many targets; 0 renders every one")
    arguments = parser.parse_args()
    print(generate(arguments.output, moment=arguments.moment, limit=arguments.limit))


if __name__ == "__main__":
    main()
