"""The check plan and run state: what each field shape's declaration buys, and the two policies that are this
artifact's own.

Which case holds which declaration is `domain_base`'s "What holds a field DECLARATION, by field shape". It carries a
case per field shape rather than one per model: the absent key, the alias walk that holds each on-disk spelling, a
`Rows` read-back, the `OmitWhenBlank` field, and the mutability declared against the base's default.
"""

import json

import pytest
from dastlib import run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.run import plan_state as plan_state_mod

from tests.helpers.alias_tables import assert_alias_table

_PLAN_TARGET = """\
name: plan-web
description: A web target whose run is finalized and recovered.
component_type: spa-frontend
product_family: plan
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {web: "https://plan.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: plan-user, role: "standard user"}
schema_urls: {}
assets:
  - id: web
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""

_PLAN_RUN_ID = "2026-08-20_prod_deep_plan-web"


def _armed_plan_run(isolated_dast):
    isolated_dast.add_target("plan-web", _PLAN_TARGET)
    isolated_dast.arm(_PLAN_RUN_ID, "plan-web")
    return str(isolated_dast.history_dir / "runs"), _PLAN_RUN_ID


def test_a_plan_and_a_state_missing_every_key_read_as_their_defaults(isolated_dast):
    """Holds every declaration in all four models at once: a deleted or renamed one turns its read into a raise.

    Not the type choice — no value here comes from the payload, so no coercion runs. The cases below hold that.

    `plan_state` and `audit_runtime` read these off `jload(path, {})`, which answers `{}` for a run whose plan has
    not been written yet — the ordinary state at the start of a run — and neither guards the reads. So a missing
    declaration costs the command, not the field.
    """
    plan_models = plan_models_mod

    row = plan_models.PlanRow.model_validate({})
    plan = plan_models.CheckPlan.model_validate({})
    state = plan_models.RunState.model_validate({})

    assert (row.id, row.check_id, row.item, row.skill, row.scope, row.rationale) == ("", "", "", "", "", "")
    assert (row.source_run, row.source_date, row.last_tested, row.origin, row.target, row.updated_at) == (
        "",
        "",
        "",
        "",
        "",
        "",
    )
    assert (plan.run_id, plan.target_name, plan.run_type, plan.tier, plan.target_host) == ("", "", "", "", "")
    assert (plan.env_rules, plan.generated_at, plan.updated_at) == ("", "", "")
    assert (plan.floor, plan.explore, plan.regression, plan.change_driven) == ([], [], [], [])
    assert (state.run_id, state.target_name, state.updated_at) == ("", "", "")
    assert (state.version, state.phase, state.wave) == (1, "2", 0)
    assert (state.runbook_done, state.change_analysis_done, state.audit_done) == (False, False, False)


def test_a_blank_status_a_blank_phase_and_a_blank_version_read_as_the_state_they_mean(isolated_dast):
    """Three fields whose blank is a named state rather than emptiness, each with a reader that branches on it.

    A row with no status is `pending`, which is what `plan_status_map` and the audit's floor gate treat as not done;
    read as `""` the row would sit in a status no reader has an arm for. A state with no phase is `2`, the phase a
    run is in once its plan exists. A version of `0` or `null` is 1, the only version there has been — read as `0`
    a stored plan would look older than every plan the engine writes.
    """
    plan_models = plan_models_mod

    assert plan_models.PlanRow.model_validate({"id": "X", "status": ""}).status == "pending"
    assert plan_models.PlanRow.model_validate({"id": "X", "status": None}).status == "pending"
    assert plan_models.PlanRow.model_validate({"id": "X", "status": "done"}).status == "done"
    # A non-empty structure, because an empty one is caught by the falsy arm: without the structured arm this reads
    # as the Python repr `"{'verdict': 'safe'}"`, a status no reader has.
    assert plan_models.PlanRow.model_validate({"id": "X", "status": {"verdict": "safe"}}).status == "pending"
    assert plan_models.RunState.model_validate({"phase": ""}).phase == "2"
    assert plan_models.RunState.model_validate({"phase": None}).phase == "2"
    assert plan_models.RunState.model_validate({"phase": 7}).phase == "7"
    assert plan_models.CheckPlan.model_validate({"version": 0}).version == 1
    assert plan_models.CheckPlan.model_validate({"version": None}).version == 1
    assert plan_models.CheckPlan.model_validate({"version": "junk"}).version == 1
    assert plan_models.RunState.model_validate({"version": 2}).version == 2


def test_a_row_status_no_reader_has_an_arm_for_is_refused_where_it_is_written(isolated_dast):
    """A row whose status is neither pending nor settled is launched by nothing and settled by nothing, so the
    run that holds it can never finish. It is refused when the row is built and when a status is set in place,
    as `plan-mark` and `check --check-id` do. A plan already on disk is read back by the rebuild's one tolerant
    reader, which carries every row it can and decides the rest again.
    """
    from dastlib.run import plan_queries
    from pydantic import ValidationError

    plan_models = plan_models_mod

    with pytest.raises(ValidationError):
        plan_models.PlanRow.model_validate({"id": "X", "status": "skipped"})
    row = plan_models.PlanRow.model_validate({"id": "X", "status": "running"})
    with pytest.raises(ValidationError):
        row.status = "Done"
    assert row.status == "running"

    stored = {"floor": [{"id": "A", "status": "done"}, {"id": "B", "status": "skipped"}]}
    assert plan_queries.plan_status_map(stored) == {("floor", "A"): "done"}


def test_the_on_disk_spelling_of_a_row_s_origin_is_from(isolated_dast):
    """Each field is written under its on-disk alias, held as a table of spellings that does not come from the code.

    A round trip cannot catch a renamed alias: `extra="allow"` keeps the de-aliased key and writes it straight
    back, so the artifact stays byte-identical. What breaks is the WRITE path — `plan_state` only writes `origin`,
    and `indexing.iter_plan_rows` reads `row["from"]` off the raw dict, so a dropped alias empties the index's
    `from` column for every change-driven and network-asset row.
    """
    plan_models = plan_models_mod

    assert_alias_table(
        plan_models.ArtifactModel,
        [plan_models.PlanRow, plan_models.RunState, plan_models.CheckPlan],
        ["PlanRow.origin<-from"],
    )


def test_a_malformed_row_in_a_section_costs_that_row_and_not_the_section(isolated_dast):
    """`Rows[PlanRow]` on a section: junk dropped, an empty entry dropped, a real row kept as a model.

    Here a plain read-back is the strongest case available, per the base's decision list: without the declaration
    the entries stay `dict`s, so `plan.floor[0].status` raises and the round trip keeps the empty row — which
    `plan_status_map` then counts as a check with no id.
    """
    plan_models = plan_models_mod

    plan = plan_models.CheckPlan.model_validate({"floor": ["not a row", {}, {"id": "DOM-XSS", "skill": "xss"}]})

    assert [row.id for row in plan.floor] == ["DOM-XSS"]
    assert plan.floor[0].status == "pending"
    assert plan.model_dump(by_alias=True, exclude_unset=True)["floor"] == [{"id": "DOM-XSS", "skill": "xss"}]


def test_a_plan_writes_updated_at_only_once_something_has_updated_it(isolated_dast):
    """The module's one `OmitWhenBlank` field, and the shape `exclude_unset` alone would not give.

    `plan-build` sets `updated_at` on every plan it writes, so the key is present in practice; a plan read from a
    file that never carried it must not gain an empty one, because a reader sorting plans by that field would then
    order a never-updated plan against the epoch rather than skipping it.
    """
    plan_models = plan_models_mod

    assert "updated_at" not in plan_models.CheckPlan.model_validate({"run_id": "r", "updated_at": ""}).model_dump(
        by_alias=True, exclude_unset=True
    )
    assert plan_models.CheckPlan.model_validate({"updated_at": "2026-08-04T09:00:00"}).model_dump(
        by_alias=True, exclude_unset=True
    )["updated_at"] == ("2026-08-04T09:00:00")


def test_a_plan_row_and_a_run_state_can_be_updated_in_place(isolated_dast):
    """All four are mutable against the base's default, and each is asserted through the operation the engine uses.

    `plan-mark`, `check --check-id` and `state-set` each update a row, a queue or a plan they have just read — a
    plan is the worklist a run advances, not a read-once record. Frozen, `cmd_check` writes the verdict to disk and
    only then raises, so the finding is recorded and its plan row never reaches `done`.
    """
    plan_models = plan_models_mod

    row = plan_models.PlanRow.model_validate({"id": "DOM-XSS"})
    row.status = "done"
    row.updated_at = "2026-08-04T09:00:00"
    state = plan_models.RunState.model_validate({})
    state.phase = "7b"
    state.audit_done = True
    plan = plan_models.CheckPlan.model_validate({})
    plan.floor = [row]
    plan.updated_at = "2026-08-04T09:00:00"

    assert (row.status, row.updated_at) == ("done", "2026-08-04T09:00:00")
    assert (state.phase, state.audit_done) == ("7b", True)
    assert (plan.updated_at, [r.id for r in plan.floor]) == ("2026-08-04T09:00:00", ["DOM-XSS"])
    # The written artifact, not only the object: what a caller assigned is what `plan-build` writes.
    assert state.model_dump(by_alias=True, exclude_unset=True)["phase"] == "7b"


def test_a_recovered_run_is_filed_as_what_it_became_and_keeps_what_it_was(isolated_dast):
    """A run finalized while its work was wedged, then recovered and completed, carries two verdicts: the
    one its facts now support, and the one that held when it was first finalized. The dashboard reads a
    recovered run as recovered rather than as the moment it was looked at, and the earlier failure stays
    on the record rather than being overwritten."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    early = plan_models_mod.TerminalOutcome(
        delivery_quality="partial",
        audit_state="failed",
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="incomplete",
        finalized_at="2026-10-08T08:37:46Z",
    )
    plan_state_mod.settle_completed_run(runs_dir, run_id, status="failed_with_partial_results", outcome=early)

    recovered = plan_models_mod.TerminalOutcome(
        delivery_quality="complete",
        audit_state="complete",
        source_verified=True,
        findings_complete=True,
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="complete",
        finalized_at="2026-10-08T19:02:00Z",
    )
    plan_state_mod.settle_completed_run(runs_dir, run_id, status="succeeded", outcome=recovered)

    status, stored = plan_state_mod.read_terminal_outcome(runs_dir, run_id)
    assert status.value == "succeeded"
    assert stored.model_dump(by_alias=True, exclude_unset=True) == recovered.model_dump(
        by_alias=True, exclude_unset=True
    )
    state = plan_models_mod.RunState.model_validate(
        isolated_dast.read_json(isolated_dast.history_dir / "runs" / run_id / "run-state.json")
    )
    assert [row.lifecycle for row in state.superseded_outcomes] == ["failed_with_partial_results"]
    assert state.superseded_outcomes[0].outcome.model_dump(by_alias=True, exclude_unset=True) == early.model_dump(
        by_alias=True, exclude_unset=True
    )


def test_a_run_short_only_on_a_postcondition_the_outcome_never_records_still_settles(isolated_dast):
    """A run can publish every finding, pass its audit and tear down cleanly and still be short — the
    durability sync, the report schema and its own open required work decide the terminal state too, and
    none of them is a field this outcome carries. Settling has to store what the selector decided, because
    a run that cannot reach a terminal state blocks the next run's restore on the same target."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    outcome = plan_models_mod.TerminalOutcome(
        delivery_quality="partial",
        audit_state="complete",
        source_verified=True,
        findings_complete=True,
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="complete",
        finalized_at="2026-11-25T05:30:00Z",
    )

    plan_state_mod.settle_completed_run(
        runs_dir, run_id, status="failed_with_partial_results", outcome=outcome
    )

    status, stored = plan_state_mod.read_terminal_outcome(runs_dir, run_id)
    assert status.value == "failed_with_partial_results"
    assert stored.delivery_quality == "partial"
    assert stored.audit_state == "complete"
    assert stored.teardown_state == "complete"


def test_a_succeeded_run_whose_delivery_was_weakened_by_a_stage_still_settles(isolated_dast):
    """Delivery quality is the weaker of what the status says and what a stage already recorded, so a run
    that met every postcondition can still deliver `degraded` — a target published under several
    repositories does exactly that when one section's revision is unread, losing the split rather than the
    findings. The terminal record has to accept the quality the finalizer chose; refusing it would leave
    that run with no terminal state, and a run without one blocks the next run on the same target."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    outcome = plan_models_mod.TerminalOutcome(
        delivery_quality="degraded",
        audit_state="complete",
        source_verified=True,
        findings_complete=True,
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="complete",
        finalized_at="2026-11-25T06:10:00Z",
    )

    plan_state_mod.settle_completed_run(runs_dir, run_id, status="succeeded", outcome=outcome)

    status, stored = plan_state_mod.read_terminal_outcome(runs_dir, run_id)
    assert status.value == "succeeded"
    assert stored.delivery_quality == "degraded"


def test_partial_results_without_a_report_is_refused(isolated_dast):
    """Partial results means findings were published and some postcondition was not met, so the two facts
    the outcome itself carries still have to agree with that state: a report the operator can read, and a
    delivery quality that does not claim the run finished. Storing one without a report would file a run as
    having delivered partial results while naming nothing delivered."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    outcome = plan_models_mod.TerminalOutcome(
        delivery_quality="partial",
        audit_state="failed",
        teardown_state="incomplete",
        finalized_at="2026-11-25T05:31:00Z",
    )

    with pytest.raises(ValueError, match="must name the report it delivered"):
        plan_state_mod.settle_completed_run(
            runs_dir, run_id, status="failed_with_partial_results", outcome=outcome
        )

    # The refusal is the point only if nothing was written: settling validates before its transaction,
    # so a reader must find the run still unsettled rather than holding a record naming no report.
    with pytest.raises(ValueError, match="terminal outcome is missing"):
        plan_state_mod.read_terminal_outcome(runs_dir, run_id)


def test_partial_results_claiming_a_finished_delivery_is_refused(isolated_dast):
    """The second fact the outcome itself carries: a run filed as short cannot also claim it delivered
    everything. Storing that pair would publish a contradiction — the lifecycle says findings are
    partial while the delivery quality the integrator reads says the run finished."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    outcome = plan_models_mod.TerminalOutcome(
        delivery_quality="complete",
        audit_state="complete",
        source_verified=True,
        findings_complete=True,
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="complete",
        finalized_at="2026-11-25T05:32:00Z",
    )

    with pytest.raises(ValueError, match="requires partial delivery"):
        plan_state_mod.settle_completed_run(
            runs_dir, run_id, status="failed_with_partial_results", outcome=outcome
        )


def test_a_stored_outcome_spelling_a_word_outside_its_vocabulary_is_refused(isolated_dast):
    """Each quality field holds a closed set, so a record spelling something else is corrupt rather than
    merely unfamiliar. Reading it back as a valid outcome would hand the integrator a quality word its
    own validator rejects, which is worse than refusing the record here."""
    stored = {
        "delivery_quality": "complete",
        "audit_state": "complete",
        "source_verified": True,
        "findings_complete": True,
        "report_ref": run_folder.AIST_REPORT_FILENAME,
        "teardown_state": "complete",
        "finalized_at": "2026-11-25T05:33:00Z",
    }
    assert plan_models_mod.TerminalOutcome.model_validate(stored).delivery_quality == "complete"

    # Matched on the vocabulary each field is refused against, not on the field name: pydantic puts the
    # field name in every error that field can raise, so matching it would pass for any reason at all.
    # `teardown_state="partial"` is the case that needs the distinction — "partial" is a real word of a
    # SIBLING vocabulary, so only naming the right one proves the fields were not conflated.
    for field, word, vocabulary in (
        ("delivery_quality", "finished", "DeliveryQuality"),
        ("audit_state", "skipped", "AuditState"),
        ("teardown_state", "partial", "TeardownState"),
        ("report_ref", "../../etc/passwd", "ReportRef"),
    ):
        with pytest.raises(ValueError, match=f"not a valid {vocabulary}"):
            plan_models_mod.TerminalOutcome.model_validate({**stored, field: word})


def test_settling_the_same_terminal_verdict_twice_changes_nothing(isolated_dast):
    """Finalization is normally the last thing that happens to a run, and repeating it answers from the
    record: the same verdict supersedes nothing and leaves no second entry."""
    runs_dir, run_id = _armed_plan_run(isolated_dast)
    outcome = plan_models_mod.TerminalOutcome(
        delivery_quality="complete",
        audit_state="complete",
        source_verified=True,
        findings_complete=True,
        report_ref=run_folder.AIST_REPORT_FILENAME,
        teardown_state="complete",
        finalized_at="2026-10-08T19:02:00Z",
    )

    plan_state_mod.settle_completed_run(runs_dir, run_id, status="succeeded", outcome=outcome)
    plan_state_mod.settle_completed_run(runs_dir, run_id, status="succeeded", outcome=outcome)

    state = plan_models_mod.RunState.model_validate(
        isolated_dast.read_json(isolated_dast.history_dir / "runs" / run_id / "run-state.json")
    )
    assert state.superseded_outcomes == []


def test_the_initial_plan_and_state_exclude_queues_owned_by_the_job_ledger(isolated_dast):
    """The artifacts `snapshot` writes state their shape without duplicating workflow jobs.

    `to_dict` writes the fields a caller set, so an artifact's completeness is the writer's statement rather than
    the model's — which is the obligation `domain_base` names for a model engine code constructs. It matters here
    because agents read this file: `dast-discovery` is told to read it as the run's current worklist and
    `dast-check-runner` calls its row the source of truth, and a plan with no `floor` key is not a plan with an
    empty floor.
    """

    plan = plan_state_mod.initial_check_plan("r", target="adminui")
    state = plan_state_mod.initial_run_state("r", target="adminui")

    assert sorted(plan) == sorted(
        [
            "version",
            "run_id",
            "target_name",
            "run_type",
            "tier",
            "target_host",
            "env_rules",
            "generated_at",
            "floor",
            "explore",
            "regression",
            "change_driven",
        ]
    )
    assert sorted(state) == sorted(
        [
            "version",
            "run_id",
            "target_name",
            "updated_at",
            "phase",
            "wave",
            "runbook_done",
            "change_analysis_done",
            "audit_done",
        ]
    )


def test_a_disposition_settles_only_the_plan_rows_its_jobs_name(tmp_path):
    """Operator tombstones are projected onto the rows the cancelled jobs name. Every other row of the
    plan — most of them, in any real run — must come back untouched: a disposition that stamped the
    whole plan would mark rows nobody settled as cancelled, and the audit would read a run that
    declined work it actually never attempted.
    """
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.run import plan_mutations

    runs_dir = tmp_path / "runs"
    run_id = "2026-08-20_qa_deep_dispositions"
    (runs_dir / run_id / "plan").mkdir(parents=True)
    (runs_dir / run_id / "plan" / "check-plan.json").write_text(json.dumps({
        "floor": [{"id": "NAMED", "item": "named by a cancelled job", "status": "pending"},
                  {"id": "UNNAMED", "item": "named by nothing", "status": "pending"}],
    }), encoding="utf-8")
    cancelled = WorkflowJob(
        job_id="row-floor-NAMED", agent_contract="check", agent_execution_version=1, purpose="check",
        objective="o", phase="6", plan_rows=["NAMED"], status="cancelled",
        disposition="cancel", disposition_reason="the operator stopped this row",
    )

    plan_mutations.apply_job_dispositions(str(runs_dir), run_id, [cancelled])

    settled = json.loads((runs_dir / run_id / "plan" / "check-plan.json").read_text(encoding="utf-8"))
    rows = {row["id"]: row for row in settled["floor"]}
    assert rows["NAMED"]["status"] == "operator-cancelled"
    assert rows["NAMED"]["rationale"] == "the operator stopped this row"
    assert rows["UNNAMED"]["status"] == "pending"
    assert "rationale" not in rows["UNNAMED"] or not rows["UNNAMED"]["rationale"]
