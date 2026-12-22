import json

from dastlib.domain import analysis_models as analysis_models_mod

ANALYSIS_TARGET = """\
name: analysis-web
description: A web target whose run carries a change analysis.
component_type: spa-frontend
product_family: analysis
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://analysis.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: analysis-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""

RUN_ID = "2026-08-20_prod_deep_analysis-web"


def test_decision_flow_step_observed_round_trips_and_flags_placeholder_seq(isolated_dast):
    step_models = analysis_models_mod
    real = step_models.DecisionFlowStep.model_validate({
        "seq": 7, "why": "read a sample bookmark", "observed": "owner=sample-b; label=demo",
    })
    placeholder = step_models.DecisionFlowStep.model_validate({"seq": "—", "why": "source review"})
    assert real.observed == "owner=sample-b; label=demo"
    assert real.model_dump(by_alias=True, exclude_unset=True) == {
        "seq": 7,
        "why": "read a sample bookmark",
        "observed": "owner=sample-b; label=demo",
    }
    # What tells a real seq from a placeholder is the value the artifact carries: the report's white-box
    # renderer keys its deep link on `isRealSeq`, so an unparseable seq has to survive as the text it was.
    assert placeholder.model_dump(by_alias=True, exclude_unset=True)["seq"] == "—"
    # observed omitted from serialization when empty (keeps existing JSON shape unchanged)
    assert "observed" not in placeholder.model_dump(by_alias=True, exclude_unset=True)


def test_a_seq_an_agent_wrote_as_text_still_links_the_step_to_its_command(isolated_dast):
    """A digit STRING becomes the number the artifact carries, and a value that is no seq costs the seq alone.

    The consumer is the report's white-box tab: `run-app.js`'s `isRealSeq` turns a step with a real seq into a
    `#seq` deep link into the command log and anything else into inert text, and the log's own rows are keyed
    `seq-<n>` from the activity's numeric seq. So an agent writing `"seq": "7"` by hand — ordinary, since it
    composes the JSON — must produce the same number every other trace carries, or the link points at no row.

    The second arm is the layer's tolerance: a malformed seq must not raise, because `reporting` and `indexing`
    do not catch it and one bad step would cost the whole `dast report` and `dast reindex` of the run.
    """
    models = analysis_models_mod

    written_as_text = models.DecisionFlowStep.model_validate({"seq": "7", "why": "read the sample bookmark"})
    assert written_as_text.model_dump(by_alias=True, exclude_unset=True)["seq"] == 7

    trace = models.DecisionTrace.model_validate(
        {
            "verdict": "vuln",
            "conclusion": "Medium — another sample user reads a private bookmark label.",
            "flow": [
                {"seq": {"activity": 7}, "why": "read the sample bookmark"},
                # A flag where a seq belongs is no seq: read as `1` it would anchor the verdict to activity #1,
                # a command with nothing to do with it, which is worse than reading as unanchored.
                {"seq": True, "why": "a flag written where a seq belongs"},
                {"seq": "7", "why": "again"},
            ],
        }
    )
    assert [step.seq for step in trace.flow] == ["", "", 7]
    assert trace.is_adequate_for_finding(), "one malformed seq cost the whole trace"


def test_every_changed_endpoint_the_analyst_listed_reaches_the_plan(isolated_dast):
    """The exhaustive endpoint delta, end to end: one plan row per endpoint, none silently dropped.

    This field exists so a changed endpoint outside the judged `prioritized_checks` subset still gets tested. Two
    tolerances decide whether it survives, and each loses the whole endpoint when it breaks: a single method
    written as a bare string (what an agent writes for a one-method endpoint) becoming a one-item list, and a
    malformed row being dropped rather than materializing a plan row for an endpoint with no path.
    """
    isolated_dast.add_target("analysis-web", ANALYSIS_TARGET)
    run_dir = isolated_dast.arm(RUN_ID, "analysis-web")
    analysis = {
        "summary": "Two endpoints changed since the previous run.",
        "changed_endpoints": [
            {"path": "/toy/readers/register", "methods": "POST", "change_type": "added", "skill": "authn"},
            {"path": "/toy/bookmarks/share", "methods": ["GET", "POST"], "change_type": "gate-changed"},
            {},
        ],
    }
    analysis_path = isolated_dast.root / "change-analysis-input.json"
    analysis_path.write_text(json.dumps(analysis), encoding="utf-8")
    isolated_dast.run("set-analysis", RUN_ID, "--file", str(analysis_path))

    isolated_dast.run("reindex")
    isolated_dast.run("plan-build", RUN_ID)

    plan = isolated_dast.read_json(run_dir / "plan" / "check-plan.json")
    endpoint_rows = [row for row in plan["change_driven"] if row["id"].startswith("CHG-EP-")]

    assert [row["id"] for row in endpoint_rows] == ["CHG-EP-01", "CHG-EP-02"], (
        "the malformed row became a plan row, or a real endpoint was dropped"
    )
    # The bare-string method reaches the row's scope as a method, which is what a check-runner reads to know
    # what to send.
    assert endpoint_rows[0]["scope"] == "POST /toy/readers/register"
    assert endpoint_rows[0]["skill"] == "authn"
    assert endpoint_rows[1]["scope"] == "GET/POST /toy/bookmarks/share"


def test_is_adequate_for_finding_distinguishes_authored_from_stub(isolated_dast):
    models = analysis_models_mod

    def trace(**kw):
        return models.DecisionTrace.model_validate(kw)

    authored = trace(
        verdict="vuln",
        conclusion="VULN — the toy bookmark handler omits its owner comparison.",
        flow=[{"seq": 7, "why": "reader-a received reader-b's toy bookmark label"}],
        origin="authored",
    )
    source_review = trace(  # no activity seq (cites file:line) but real reasoning + conclusion
        verdict="vuln",
        conclusion="Medium — the toy badge lookup omits its owner filter.",
        flow=[{"seq": "—", "why": "demo_badges.py selects a badge without its owner key (source review)"}],
        origin="authored",
    )
    synthesized_stub = trace(
        verdict="vuln",
        conclusion="",
        flow=[{"seq": 8, "why": "curl /toy/bookmarks/red"}],
        origin="synthesized",
    )
    legacy_degenerate_stub = trace(  # old backfill: no origin, conclusion is the bare status word
        verdict="vuln",
        conclusion="vuln",
        flow=[{"seq": 8, "why": "curl /toy/bookmarks/red"}],
    )
    assert authored.is_adequate_for_finding()
    assert source_review.is_adequate_for_finding()  # seq-anchoring NOT required
    assert not synthesized_stub.is_adequate_for_finding()  # origin=synthesized never passes
    assert not legacy_degenerate_stub.is_adequate_for_finding()  # "→ vuln" carries no information
