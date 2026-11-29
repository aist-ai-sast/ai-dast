"""What an agent may reach: a related asset it proved, and the boundary nothing inside the run may widen."""

import json

import pytest
from dastlib.scenarios import registry as scenarios_registry
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import facts as facts_mod
from dastlib.workflow.store import JobInvalid, WorkflowStore

from tests.conftest import write_sealed_launch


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
                None,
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
        None, asset="api.qa.example", discovered=facts_mod.armed_assets(str(runs_dir), run_id)
    )

    assert accepted is True
    assert "armed host" in because


def test_an_endpoint_on_another_host_is_refused_however_the_relation_was_proved(tmp_path):
    """The boundary is what the operator authorised before the run, and no evidence inside the run widens
    it: this is a refusal rather than a gate, because there is nothing for a policy to answer."""
    runs_dir, run_id = _run(tmp_path, host="https://qa.example")
    scenario = scenarios_registry.resolve("blackbox")

    accepted, because = scenario.accepts_related_asset(
        None, asset="prod.other-company.example", discovered=facts_mod.armed_assets(str(runs_dir), run_id)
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
    tmp_path, relations, *, new_jobs=(), engagement=("qa.example",), run_id="2026-08-20_qa_deep_scope"
):
    """Run one agent result's relations and child jobs through the applicator's own admission.

    `engagement` is the frozen authority pool and `scoped` is the slice this run selected from it. They
    differ in a real network run, and a case that leaves them equal cannot tell the two apart — which is
    exactly the distinction the child-job narrowing turns on.
    """
    from types import SimpleNamespace

    from dastlib.domain.agent_execution_models import AgentNewJob, AgentScopeRelation
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import agent_result_publication as result_publication_mod

    runs_dir, run_id = _run(tmp_path, engagement=list(engagement), scoped=["qa.example"], run_id=run_id)
    (runs_dir / run_id / "work" / "target-spec.json").write_text(
        json.dumps({"name": "t", "scenario_type": "blackbox", "hosts": ["qa.example"]}),
        encoding="utf-8",
    )
    store = WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))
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
    for sequence in sorted({seq for row in relations for seq in row.get("evidence_seqs", [])}):
        evidence_ref = f"evidence/auto/{sequence:04d}.txt"
        (runs_dir / run_id / evidence_ref).write_text("observed relation\n", encoding="utf-8")
        evidence_rows.append({"seq": sequence, "evidence_file": evidence_ref})
    (runs_dir / run_id / "activity.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in evidence_rows), encoding="utf-8"
    )
    prepared = result_publication_mod.prepare_scope_and_jobs(
        store,
        SimpleNamespace(runs_dir=str(runs_dir), operator_workspace_dir=""),
        run_id,
        job,
        result,
    )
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

    assert [row.relation.asset for row in prepared.relations] == ["api.qa.example", "edge.api.qa.example"]
    assert store.scope_relations(run_id) == ()

    agent_result_apply(store, run_id, prepared)

    assert store.scope_relations(run_id) == ("api.qa.example", "edge.api.qa.example")


def agent_result_apply(store, run_id, prepared):
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import agent_result_publication as result_publication_mod

    result_publication_mod.apply_scope_and_jobs(
        store, run_id, WorkflowJob(job_id="step-blackbox-recon", agent_contract="recon"), prepared
    )


def test_a_relation_seeded_from_an_asset_the_run_never_admitted_is_refused(tmp_path):
    """Naming an outside host as the seed is how an unrelated asset would otherwise walk in: the asset
    itself may look admissible while nothing this run reached ever led to it."""
    from dastlib.workflow.agent_result import AgentResultInvalid

    with pytest.raises(AgentResultInvalid, match="has not admitted"):
        _prepared_relations(
            tmp_path,
            [
                {
                    "asset": "api.qa.example",
                    "seed_asset": "attacker.example",
                    "relation": "claimed",
                    "evidence_seqs": [41],
                },
            ],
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
    assert granted.engagement_boundary == facts_mod.ENGAGEMENT_BOUNDARY
