"""What an agent may reach: a related asset it proved, and the boundary nothing inside the run may widen."""

import json

import pytest
from dastlib import kernel
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios import registry as scenarios_registry
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import facts as facts_mod
from dastlib.workflow.store import JobInvalid, WorkflowStore

from tests.conftest import instance_layout, write_sealed_launch


def _run(tmp_path, *, host="qa.example", scoped=None, engagement=None, run_id="2026-08-20_qa_deep_scope"):
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "t", "target_host": host, "env_rules": "controlled-write"}), encoding="utf-8"
    )
    if scoped is not None:
        # `{"version": 1, "all": [<strings>]}` — the only shape `run.scoped_assets` writes, and the only
        # one it will read back.
        (runs_dir / run_id / "snapshot" / "assets-scoped.json").write_text(
            json.dumps({"version": 1, "all": list(scoped)}), encoding="utf-8"
        )
    if engagement is not None:
        write_sealed_launch(runs_dir, run_id, target="t", engagement_assets=list(engagement))
    return runs_dir, run_id


#: The spec a host-bound run was armed with: one asset at the armed host, and nothing excluded.
_ARMED_SPEC = TargetSpec.from_mapping({
    "name": "t",
    "assets": [{"id": "app"}],
    "environments": {"default_tier": "qa", "qa": {"rules": "controlled-write", "addresses": {"app": "https://qa.example"}}},
})


def test_the_armed_surface_is_the_frozen_slice_when_the_run_has_one(tmp_path):
    """A scenario that slices a discovered pool freezes what this run may reach; one that tests a single
    service resolves one host. Both answers come from the run's own snapshot, not from a spec read today."""
    runs_dir, run_id = _run(tmp_path, scoped=["a.example", "b.example"])
    assert facts_mod.armed_assets(str(runs_dir), run_id) == ("a.example", "b.example")

    plain_dir, plain_id = _run(tmp_path / "single", host="https://qa.example/app")
    assert facts_mod.armed_assets(str(plain_dir), plain_id) == ("https://qa.example/app",)


def test_the_boundary_compares_parsed_hosts_rather_than_string_suffixes(tmp_path):
    """Every host-bound scenario uses the same parsed-host boundary for all accepted and hostile forms."""
    cases = (
        # A foreign host that merely ENDS in an armed one. A suffix test over the raw string admitted all
        # four of these, and the accepted relation then recorded that the operator's boundary covered a
        # third party's host.
        ("evil.example?x=.qa.example", False),
        ("evil.example#.qa.example", False),
        ("evil.example .qa.example", False),
        ("evil.example,.qa.example", False),
        ("notqa.example", False),
        ("[::1]", False),
        ("", False),
        # The forms an agent legitimately writes for an armed host.
        ("api.qa.example", True),
        ("https://api.qa.example/v2/users", True),
        ("QA.EXAMPLE.", True),
        ("qa.example:8443", True),
    )
    for scenario_type in ("blackbox", "source-driven"):
        for index, (asset, accepted) in enumerate(cases):
            runs_dir, run_id = _run(tmp_path / scenario_type / str(index), host="https://qa.example")
            scenario = scenarios_registry.resolve(scenario_type)
            answer, because = scenario.accepts_related_asset(
                _ARMED_SPEC,
                asset=asset,
                discovered=facts_mod.armed_assets(str(runs_dir), run_id),
            )
            assert answer is accepted, (scenario_type, asset, because)


def test_a_related_endpoint_below_an_armed_host_is_inside_the_engagement(tmp_path):
    """R26's growth axis: a related endpoint the agent proved is work it may do without an operator, as
    long as it stays inside what the run was armed with."""
    runs_dir, run_id = _run(tmp_path, host="https://qa.example")
    scenario = scenarios_registry.resolve("blackbox")

    accepted, because = scenario.accepts_related_asset(
        _ARMED_SPEC, asset="api.qa.example", discovered=facts_mod.armed_assets(str(runs_dir), run_id)
    )

    assert accepted is True
    assert "armed host" in because


def test_an_endpoint_on_another_host_is_refused_however_the_relation_was_proved(tmp_path):
    """The boundary is what the operator authorised before the run, and no evidence inside the run widens
    it: this is a refusal rather than a gate, because there is nothing for a policy to answer."""
    runs_dir, run_id = _run(tmp_path, host="https://qa.example")
    scenario = scenarios_registry.resolve("blackbox")

    accepted, because = scenario.accepts_related_asset(
        _ARMED_SPEC, asset="prod.other-company.example", discovered=facts_mod.armed_assets(str(runs_dir), run_id)
    )

    assert accepted is False
    assert "another engagement" in because


def test_perimeter_related_scope_uses_the_full_frozen_pool_not_the_selected_slice(tmp_path):
    """The selected slice is seed/floor, not a hard scope. An unselected name this run discovered is
    admissible, while a name absent from that immutable pool is not this organisation's to touch."""
    runs_dir, run_id = _run(
        tmp_path,
        scoped=["selected.example"],
        engagement=["selected.example", "unselected-owned.example"],
    )
    scenario = scenarios_registry.resolve("network")
    selected = facts_mod.armed_assets(str(runs_dir), run_id)
    discovered = facts_mod.engagement_assets(str(runs_dir), run_id)

    assert selected == ("selected.example",)
    assert scenario.accepts_related_asset(None, asset="unselected-owned.example", discovered=discovered)[0] is True
    assert scenario.accepts_related_asset(None, asset="guessed.example", discovered=discovered)[0] is False


def test_an_accepted_relation_is_recorded_once_with_the_reason_it_was_accepted(tmp_path):
    """The ledger of relations is separate from the plan: it says what the run may REACH, so an asset in
    it can take ordinary child jobs without asking again — which is why the reason is stored beside it."""
    runs_dir, run_id = _run(tmp_path)
    store = WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))

    store.add_scope_relation(
        run_id,
        {
            "asset": "api.qa.example",
            "seed_asset": "qa.example",
            "relation": "same TLS certificate",
            "evidence_seqs": [41],
            "parent_job_id": "row-floor-AUTH",
        },
        accepted_because="an armed host of this run, or below one",
    )
    store.add_scope_relation(
        run_id, {"asset": "api.qa.example", "relation": "seen again"}, accepted_because="already known"
    )

    assert store.scope_relations(run_id) == ("api.qa.example",)
    stored = json.loads((runs_dir / run_id / "work" / "scope-relations.json").read_text())["relations"]
    assert len(stored) == 1
    assert stored[0]["relation"] == "same TLS certificate"
    assert stored[0]["accepted_because"] == "an armed host of this run, or below one"
    assert stored[0]["recorded_at"]


def _prepared_relations(
    tmp_path, relations, *, new_jobs=(), engagement=("qa.example",), run_id="2026-08-20_qa_deep_scope",
    sources=(), project_root="", unrecorded_seqs=(), exclude=(),
):
    """Run one agent result's relations and child jobs through the applicator's own admission.

    `engagement` is the frozen authority pool and `scoped` is the slice this run selected from it. They
    differ in a real network run, and a case that leaves them equal cannot tell the two apart — which is
    exactly the distinction the child-job narrowing turns on. A `project_root` is a host composition: its
    store judges whether the run could ever perform a proposed check, as the applicator's store does. A
    sequence in `unrecorded_seqs` is cited by a relation but absent from the run's activity trail.
    """
    from types import SimpleNamespace

    from dastlib import run_folder
    from dastlib.domain.agent_execution_models import AgentNewJob, AgentScopeRelation
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.registry import targets as targets_mod
    from dastlib.run import plan_values as plan_values_mod
    from dastlib.workflow import agent_result_publication as result_publication_mod

    runs_dir, run_id = _run(tmp_path, engagement=list(engagement), scoped=["qa.example"], run_id=run_id)
    kernel.jdump(run_folder.workflow_launch_spec_file(str(runs_dir), run_id), {
        "name": "t", "scenario_type": "blackbox", "hosts": ["qa.example"],
        **({"sources": list(sources)} if sources else {}),
        **({"exclude": list(exclude)} if exclude else {}),
    })
    layout = instance_layout(project_root or tmp_path, runs_dir=runs_dir)
    if project_root:
        # What plan-build binds before any proposal can arrive, by plan-build's own owner.
        plan_values_mod.bind_plan_values(
            str(runs_dir), run_id, layout, targets_mod.launch_spec(str(runs_dir), run_id),
        )
    store = WorkflowStore(
        str(runs_dir), project_root=project_root, redactor=ProjectRedactor((), ()),
        performability=plan_values_mod.performability_judge(layout) if project_root else None,
    )
    job = store.add_job(
        run_id,
        WorkflowJob(
            job_id="step-blackbox-recon",
            purpose="discover",
            objective="Interpret passive recon",
            phase="0",
            agent_contract="recon",
            agent_execution_version=1,
        ),
    )
    result = SimpleNamespace(
        scope_relations=[AgentScopeRelation(**row) for row in relations],
        new_jobs=[AgentNewJob(**row) for row in new_jobs],
        rejected_new_jobs=(),
    )
    evidence_dir = runs_dir / run_id / "evidence" / "auto"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_rows = []
    for sequence in sorted({seq for row in relations for seq in row.get("evidence_seqs", [])} - set(unrecorded_seqs)):
        evidence_ref = f"evidence/auto/{sequence:04d}.txt"
        (runs_dir / run_id / evidence_ref).write_text("observed relation\n", encoding="utf-8")
        evidence_rows.append({"seq": sequence, "evidence_file": evidence_ref})
    (runs_dir / run_id / "activity.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in evidence_rows), encoding="utf-8"
    )
    prepared = result_publication_mod.prepare_scope_and_jobs(store, layout, run_id, job, result)
    return store, run_id, prepared


def test_the_first_relation_of_a_run_is_seeded_by_the_frozen_engagement(tmp_path):
    """The relation ledger is empty until a relation is accepted, so the frozen engagement is what the
    first one is proved from. Admitting the first relation then lets the next be seeded from it."""
    store, run_id, prepared = _prepared_relations(
        tmp_path,
        [
            {
                "asset": "api.qa.example",
                "seed_asset": "qa.example",
                "relation": "same TLS certificate",
                "evidence_seqs": [41],
            },
            {
                "asset": "edge.api.qa.example",
                "seed_asset": "api.qa.example",
                "relation": "redirect target",
                "evidence_seqs": [44],
            },
        ],
    )

    assert [row.asset for row in prepared.relations] == ["api.qa.example", "edge.api.qa.example"]
    assert store.scope_relations(run_id) == ()

    agent_result_apply(store, run_id, prepared)

    assert store.scope_relations(run_id) == ("api.qa.example", "edge.api.qa.example")


def agent_result_apply(store, run_id, prepared):
    from dastlib.workflow import agent_result_publication as result_publication_mod

    result_publication_mod.apply_scope_and_jobs(store, run_id, prepared)


def test_a_relation_seeded_from_an_asset_the_run_never_admitted_is_refused(tmp_path):
    """Naming an outside host as the seed is how an unrelated asset would otherwise walk in: the asset
    itself may look admissible while nothing this run reached ever led to it.

    The refusal is kept as a fact rather than failing the result: the relation is stored among the
    refused ones with its reason, admits nothing, and the rest of the result is still applied."""
    from dastlib.domain.workflow_models import WorkflowOperation

    store, run_id, prepared = _prepared_relations(
        tmp_path,
        [
            {
                "asset": "api.qa.example",
                "seed_asset": "attacker.example",
                "relation": "claimed",
                "evidence_seqs": [41],
            },
            {
                "asset": "edge.qa.example",
                "seed_asset": "qa.example",
                "relation": "redirect target",
                "evidence_seqs": [42],
            },
            {
                "asset": "prod.other-company.example",
                "seed_asset": "qa.example",
                "relation": "shared login form",
                "evidence_seqs": [43],
            },
        ],
    )

    assert [row.asset for row in prepared.relations] == ["edge.qa.example"]
    assert [row.asset for row in prepared.refused] == ["api.qa.example", "prod.other-company.example"]
    assert "has not admitted" in prepared.refused[0].refused_because
    # Seeded from an admitted host, yet outside it: the scenario's own boundary is what refused it.
    assert "another engagement" in prepared.refused[1].refused_because

    agent_result_apply(store, run_id, prepared)

    assert store.scope_relations(run_id) == ("edge.qa.example",)
    stored = json.loads((tmp_path / "runs" / run_id / "work" / "scope-relations.json").read_text())
    assert [row["asset"] for row in stored["relations"]] == ["edge.qa.example"]
    assert [(row["asset"], row["seed_asset"], row["parent_job_id"]) for row in stored["refused"]] == [
        ("api.qa.example", "attacker.example", "step-blackbox-recon"),
        ("prod.other-company.example", "qa.example", "step-blackbox-recon"),
    ]
    assert "has not admitted" in stored["refused"][0]["refused_because"]
    assert all(row["recorded_at"] for row in stored["refused"])
    rejected = [event.message for event in store.ledger(run_id).events
                if event.operation == WorkflowOperation.ADMISSION_REJECTED]
    assert len(rejected) == 2
    assert "api.qa.example" in rejected[0] and "attacker.example" in rejected[0]
    assert "prod.other-company.example" in rejected[1]


def test_a_relation_citing_evidence_the_trail_does_not_hold_refuses_the_whole_result(tmp_path):
    """A relation resting on evidence that does not exist is a false statement, not a scope question, so
    the result is refused outright rather than recorded as a refused relation."""
    from dastlib.workflow.agent_result import AgentResultInvalid

    with pytest.raises(AgentResultInvalid, match="cites \\[41\\], which the activity log holds no evidence for"):
        _prepared_relations(
            tmp_path,
            [
                {
                    "asset": "api.qa.example",
                    "seed_asset": "qa.example",
                    "relation": "same TLS certificate",
                    "evidence_seqs": [41],
                },
            ],
            unrecorded_seqs=(41,),
        )


def test_a_follow_up_check_is_due_at_the_depth_phase_not_the_phase_that_found_it(tmp_path):
    """A recon job runs at Phase 0, before the plan exists. A check it proves is depth work, so it is
    queued for the depth phase rather than for the phase of the job that returned it."""
    from dastlib.domain import plan_models

    _store, _run_id, prepared = _prepared_relations(
        tmp_path,
        [
            {
                "asset": "api.qa.example",
                "seed_asset": "qa.example",
                "relation": "same TLS certificate",
                "evidence_seqs": [41],
            }
        ],
        new_jobs=[
            {
                "objective": "Probe the admin router the certificate exposed",
                "skill": "403bypass",
                "scope": ["api.qa.example"],
                "inputs": ["admin router"],
            }
        ],
    )

    assert [job.phase for job in prepared.jobs] == [plan_models.SECTION_PHASE["explore"]]
    assert [job.scope for job in prepared.jobs] == [["api.qa.example"]]


def test_a_child_job_may_scope_only_what_a_relation_admitted(tmp_path):
    """A relation is what widens reach, not membership of the engagement pool the run was armed against.

    `pool.example` is inside the frozen engagement and outside this run's selected slice, so it is a
    host the seeding set admits and no relation has proved. A child job on it is refused — which is the
    whole point of narrowing what the child-job check is handed, and a case where the pool and the slice
    are the same set cannot show it.
    """
    _store, _run_id, prepared = _prepared_relations(
            tmp_path,
            [],
            engagement=("qa.example", "pool.example"),
            new_jobs=[
                {
                    "objective": "Probe a pool host no relation proved",
                    "skill": "403bypass",
                    "scope": ["pool.example"],
                    "inputs": ["admin router"],
                }
            ],
    )
    assert not prepared.jobs
    assert len(prepared.rejected) == 1
    assert "may not reach" in prepared.rejected[0].reason


def test_neither_a_relation_nor_a_child_job_reaches_a_host_the_engagement_excludes(tmp_path):
    """Below an armed host is not enough when the target excludes it: the relation is refused with the entry
    that excludes it, and a child job scoping that host is refused rather than handed to an agent."""
    _store, _run_id, prepared = _prepared_relations(
        tmp_path,
        [{"asset": "go.qa.example", "seed_asset": "qa.example", "relation": "API host in the bundle",
          "evidence_seqs": [41]}],
        new_jobs=[{"objective": "Probe the excluded API host", "skill": "403bypass", "scope": ["go.qa.example"],
                   "inputs": ["api router"]}],
        exclude=("*.qa.example",),
    )
    assert not prepared.relations
    assert "*.qa.example" in prepared.refused[0].refused_because
    assert not prepared.jobs
    assert "*.qa.example" in prepared.rejected[0].reason


def test_a_relation_naming_no_asset_is_refused(tmp_path):
    runs_dir, run_id = _run(tmp_path)
    store = WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))

    with pytest.raises(JobInvalid, match="names the asset"):
        store.add_scope_relation(run_id, {"relation": "guessed"}, accepted_because="")


def test_an_added_job_cannot_widen_the_tier_the_run_operates_under(tmp_path):
    """Authority is granted by the run, not declared by the caller: an agent adding work for a lead it
    found may say what to investigate and not what it is allowed to do."""
    runs_dir, run_id = _run(tmp_path)
    store = WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))

    with pytest.raises(JobInvalid, match="this run grants 'controlled-write'"):
        store.add_job(
            run_id,
            {
                "job_id": "self-granted",
                "objective": "chase a lead",
                "env_rules": "full",
                "agent_contract": "research",
                "agent_execution_version": 1,
            },
        )

    granted = store.add_job(
        run_id,
        {
            "job_id": "honest",
            "objective": "chase a lead",
            "agent_contract": "research",
            "agent_execution_version": 1,
        },
    )
    assert granted.env_rules == "controlled-write"


_SOURCE_REVIEW = "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n x \"$source_root\"\n"


def _source_follow_up(tmp_path, repository, *, skill_text=_SOURCE_REVIEW):
    """A check result proposing a source-review follow-up on a target declaring two repositories."""
    for repo in ("compute", "shared"):
        (tmp_path / "source-target" / repo / ".git").mkdir(parents=True)
    skill = tmp_path / ".claude" / "commands" / "checks" / "source-review.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(skill_text, encoding="utf-8")
    return _prepared_relations(
        tmp_path, [], project_root=str(tmp_path),
        sources=[{"repo": "compute", "path": "handler", "role": "backend"},
                 {"repo": "shared", "path": "nx", "role": "authorization library"}],
        new_jobs=[{
            "objective": "Does the shared library's unverified-claims branch decide for every consumer?",
            "skill": "source-review", "scope": ["qa.example"], "inputs": ["shared http/jwt.go"],
            **({"repository": repository} if repository else {}),
        }],
    )


def test_a_source_follow_up_on_a_multi_repository_target_binds_the_repository_it_names(tmp_path):
    """A check's follow-up is admitted by the rule a plan row is held to. Naming no repository on a target
    declaring two, it can bind no checkout, so it is refused back at once rather than minted as a job that
    dies when its input is built; naming one, it is minted carrying it."""
    from dastlib.domain.workflow_models import RejectedProposal

    _store, _run_id, unnamed = _source_follow_up(tmp_path / "unnamed", repository="")
    _store, _run_id, named = _source_follow_up(tmp_path / "named", repository="shared")

    assert unnamed.jobs == ()
    assert [type(row) for row in unnamed.rejected] == [RejectedProposal]
    assert "more than one repository (compute, shared)" in unnamed.rejected[0].reason
    assert [(job.skill, job.repository) for job in named.jobs] == [("source-review", "shared")]
    assert named.rejected == ()


def test_check_work_added_by_any_route_is_held_to_the_rule_a_result_is(tmp_path):
    """`workflow-add-job` and carried work reach the ledger through `add_job`, not through a result; were
    the rule applied above the store, they would mint the job a result's follow-up is refused."""
    from dastlib.workflow import agent_check_admission as admission_mod

    store, run_id, _prepared = _source_follow_up(tmp_path, repository="shared")
    unnamed = admission_mod.proposed_check(
        store, parent_job_id="step-blackbox-recon", objective="Review the shared library",
        skill="source-review", scope=["qa.example"], inputs=["shared http/jwt.go"],
    )

    with pytest.raises(JobInvalid, match="more than one repository"):
        store.add_job(run_id, unnamed)


def test_workflow_add_job_refuses_check_work_its_run_could_never_perform(tmp_path, capsys):
    """The CLI's own store judges an attended work order as a result's proposal is judged: one naming no
    repository on a target declaring two is refused by name, and one naming a declared repository is
    added carrying it."""
    from argparse import Namespace

    from dastlib.cli import registry as registry_mod

    from tests.conftest import registry_runtime

    _store, run_id, _prepared = _source_follow_up(tmp_path, repository="shared")
    runtime = registry_runtime(tmp_path)
    order = {"objective": "Review the shared library", "skill": "source-review", "scope": ["qa.example"],
             "inputs": ["shared http/jwt.go"]}

    def add(work_order):
        path = tmp_path / "order.json"
        path.write_text(json.dumps(work_order), encoding="utf-8")
        return registry_mod._run_workflow_add_job(
            Namespace(run_id=run_id, parent="step-blackbox-recon", file=str(path)), runtime,
        )

    refused = add(order)
    refusal = capsys.readouterr().err
    added = add({**order, "repository": "shared"})

    assert refused == 4
    assert "can never perform" in refusal and "more than one repository (compute, shared)" in refusal
    assert added is None
    job_id = json.loads(capsys.readouterr().out)["job_id"]
    assert [job.repository for job in WorkflowStore(runtime.layout.runs_dir).ledger(run_id).jobs
            if job.job_id == job_id] == ["shared"]


def test_an_operator_edit_naming_the_repository_answers_a_repository_refusal(tmp_path):
    """A lead refused for naming no repository is retained, and the operator queue — the one path the
    host CLI and the gateway share — judges an edit of it as the lead was judged: an edit that leaves the
    repository unnamed is refused again, and one naming a declared repository admits the work with it."""
    from types import SimpleNamespace

    from dastlib.workflow import agent_result_publication as result_publication_mod, application

    store, run_id, prepared = _source_follow_up(tmp_path, repository="")
    result_publication_mod.apply_scope_and_jobs(store, run_id, prepared)
    lead = store.ledger(run_id).rejected_proposals[0].proposal.job_id
    layout = instance_layout(tmp_path, runs_dir=tmp_path / "runs")
    runtime = SimpleNamespace(layout=layout, load_spec=lambda _name: None, history_db=lambda: None)
    runtime.for_run = lambda _run_id: runtime

    def edit(request_id, changes):
        return application.control_queue(runtime, run_id, {
            "action": "edit", "item_id": lead, "request_id": request_id, "reason": "answer the refusal",
            "expected_revision": store.ledger(run_id).revision, "changes": changes,
        }, actor="operator", redactor=ProjectRedactor((), ()))

    with pytest.raises(JobInvalid, match="more than one repository"):
        edit("narrow-it", {"objective": "Review only the unverified-claims branch"})
    receipt = edit("name-it", {"repository": "shared"})

    assert receipt.status == "admitted"
    assert [(job.job_id, job.repository) for job in store.ledger(run_id).jobs if job.job_id == lead] == [
        (lead, "shared"),
    ]


def test_a_proposal_naming_a_broken_check_file_is_left_to_the_packet_builder(tmp_path):
    """A check file whose front matter does not parse is the file's defect: a plan row naming it is left
    for its packet build to refuse by name, and a proposal is held to the same rule, so the parent's whole
    result — its verdicts included — is not lost to it."""
    _store, _run_id, prepared = _source_follow_up(
        tmp_path, repository="shared", skill_text="---\nname: source-review\narguments: [unclosed\n",
    )

    assert [job.skill for job in prepared.jobs] == ["source-review"]
