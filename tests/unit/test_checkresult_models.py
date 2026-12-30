"""The recorded check-result rows: what their declarations buy, and the identity rule that decides row count.

Which case holds which declaration is `domain_base`'s "What holds a field DECLARATION, by field shape". These are
eight `Text` fields, no alias and no `OmitWhenBlank`, and every one has a reader that binds it into a sqlite
column — so the absent-key case holds all eight at once and the malformed-value case holds them at that reader.
`RecordedCheckResult` is also constructed by engine code, so the writer's whole key set is asserted in
`test_mutation_commands.py`, for the reason `domain_base` gives.
"""

import json
from argparse import Namespace

import pytest
from dastlib.domain import check_result_models as check_result_models_mod

from tests.conftest import register_plan_rows

_CHECKRESULT_TARGET = """\
name: checkresult-web
description: A web target whose run records verdict rows.
component_type: spa-frontend
product_family: checkresult
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://checkresult.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: checkresult-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_a_row_missing_every_key_reads_as_blanks_rather_than_raising(isolated_dast):
    """Holds all eight declarations at once: deletion, rename and a wrong type each turn one read into a raise.

    `indexing` reads all eight off every row of `check_results.json` and binds them positionally, and nothing on
    that path catches. A row an agent wrote without `check_id` — or written before a field existed — must read as
    blank, because the cost of a raise here is the run's whole reindex rather than one field of one row.
    """
    models = check_result_models_mod

    blank = models.RecordedCheckResult.model_validate({})

    assert (
        blank.target,
        blank.item,
        blank.status,
        blank.hypothesis,
        blank.reasoning,
        blank.evidence_seqs,
        blank.evidence_files,
        blank.check_id,
    ) == ("", "", "", "", "", "", "", "")


def test_a_recorded_row_round_trips_with_its_keys_in_place(isolated_dast):
    """Every key the file carried, unchanged and in order, including one this code does not model.

    Order is asserted as well as content because it is the artifact's own: declared fields serialize in definition
    order and retained unknown keys after them, so REORDERING the declarations rewrites every row of every
    `check_results.json` while dict equality sees no change. Deleting a declaration is held by the absent-key case
    above, which fails louder.
    """
    payload = [
        {
            "target": "twostand",
            "item": "AUTHN updated",
            "status": "vuln",
            "hypothesis": "updated hypothesis",
            "reasoning": "updated reasoning",
            "evidence_seqs": "3",
            "evidence_files": "",
            "check_id": "AUTHN",
            "prod_status": "prod-vulnerable",
        },
        {
            "target": "twostand",
            "item": "novel chain",
            "status": "inconclusive",
            "hypothesis": "novel hypothesis 2",
            "reasoning": "novel reasoning 2",
            "evidence_seqs": "5",
            "evidence_files": "",
            "check_id": "",
        },
    ]

    recorded = check_result_models_mod.RecordedCheckResults.from_list(payload)

    assert len(recorded.rows) == 2
    assert recorded.rows[0].check_id == "AUTHN"
    assert recorded.rows[1].item == "novel chain"
    written = recorded.to_list()
    assert written == payload
    assert [list(row) for row in written] == [list(row) for row in payload], (
        "a row's keys came back in a different order, which a diff of the artifact reads as a change"
    )
    # A torn artifact still reads as no verdicts, which is what keeps a run moving.
    assert check_result_models_mod.RecordedCheckResults.from_list({"not": "a list"}).rows == []
    # An already-wrapped holder is the one input that must not be tolerated: wrapping it yields an EMPTY
    # holder, and a caller asking whether a confirmed finding owes a production verdict would read that
    # silence as "owes nothing" and deliver the finding with no verdict.
    with pytest.raises(ValueError, match="not an already-wrapped holder"):
        check_result_models_mod.RecordedCheckResults.from_list(recorded)


def test_a_malformed_value_reaches_no_column_as_itself(isolated_dast):
    """`dast reindex` indexes the run, and every column gets text — never the value's Python repr.

    An agent writing `reasoning` as a list of bullet points is the ordinary case, and where that value goes decides
    which defect this holds. Under the hand-written mapping this module replaced, `str(value or "")` made it
    `"['the proxy strips it', …]"` and put that in a column the run report and the triage board render. With no
    declaration at all it reaches the sqlite driver as a `list`, which refuses the bind and exits the run's whole
    reindex non-zero. `Text` costs the field and nothing else, which is what this asserts.

    Seven of the eight are malformed here; `item` stays text because it is what identifies the row in the query,
    and its own declaration is held by the absent-key case above.
    """
    isolated_dast.add_target("checkresult-web", _CHECKRESULT_TARGET)
    run_id = "2026-08-20_prod_deep_checkresult-web"
    run_dir = isolated_dast.arm(run_id, "checkresult-web")
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", "https://checkresult.example.test",
        "--item", "AUTHN: login/session handling", "--check-id", "AUTHN", "--status", "safe",
        "--reasoning", "a legitimately recorded verdict",
    )
    results_path = run_dir / "check_results.json"
    rows = json.loads(results_path.read_text(encoding="utf-8"))
    # Every field, not a representative one: each has its own declaration, and the type on seven of them would be
    # unheld by a case that malforms the eighth.
    identifying_item = rows[0]["item"]
    rows[0] = {
        "target": ["twostand"],
        "item": identifying_item,
        "status": {"verdict": "safe"},
        "hypothesis": ["a", "b"],
        "reasoning": ["the proxy strips it", "the gate is upstream"],
        "evidence_seqs": {"from": 12, "to": 14},
        "evidence_files": ["evidence/auto/0001.txt"],
        "check_id": {"id": "NET-twostand-authn"},
    }
    results_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")

    reindexed = isolated_dast.run("reindex")

    assert "reindexed" in reindexed.stdout
    indexed = isolated_dast.db_rows(
        "SELECT target, status, hypothesis, reasoning, evidence_seqs, evidence_files, check_id "
        "FROM check_results WHERE run_id=? AND item=?",
        (run_id, identifying_item),
    )
    assert indexed == [("", "", "", "", "", "", "")], indexed


def test_the_same_item_on_two_assets_keeps_two_verdict_rows(isolated_dast):
    """Target separates the real ambiguity where one exact item occurs on two assets."""
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "NET-twostand-authn")

    def record(target, status, seqs):
        isolated_dast.load_command("check")(
            Namespace(
                run_id=run_id,
                target=target,
                item="Header trust candidate",
                status=status,
                hypothesis="",
                reasoning="",
                evidence_seqs=seqs,
                evidence_files="", severity=None,
                check_id="NET-twostand-authn",
            )
        )

    record("twostand", "safe", "1")
    record("qa.twostand.example", "vuln", "7")

    rows = isolated_dast.read_json(run_dir / "check_results.json")

    assert len(rows) == 2
    assert {(row["target"], row["status"]) for row in rows} == {
        ("twostand", "safe"),
        ("qa.twostand.example", "vuln"),
    }


def test_re_recording_an_item_under_other_registered_work_keeps_both_results(isolated_dast, capsys):
    """Registered work cannot acquire another check's result by choosing the same item."""
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AGENT-first", "NET-twostand-tls")

    def record(check_id, status, seqs):
        isolated_dast.load_command("check")(
            Namespace(
                run_id=run_id,
                target="twostand",
                item="TLS renegotiation on the admin listener",
                status=status,
                hypothesis="",
                reasoning="",
                evidence_seqs=seqs,
                evidence_files="", severity=None,
                check_id=check_id,
            )
        )

    record("AGENT-first", "inconclusive", "4")
    record("NET-twostand-tls", "vuln", "9")

    rows = isolated_dast.read_json(run_dir / "check_results.json")

    assert not capsys.readouterr().err
    assert len(rows) == 2
    assert rows[0]["check_id"] == "AGENT-first"
    assert rows[0]["status"] == "inconclusive"
    assert rows[0]["evidence_seqs"] == "4"
    assert rows[1]["check_id"] == "NET-twostand-tls"
    assert rows[1]["status"] == "vuln"
    assert rows[0]["verdict_id"] != rows[1]["verdict_id"]


def test_the_same_item_under_two_assets_stays_separate_despite_different_provenance(isolated_dast):
    """Asset plus exact item owns the row; neither registered check id merges two assets."""
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "NET-twostand-tls", "AGENT-second")

    def record(target, check_id, status, seqs):
        isolated_dast.load_command("check")(
            Namespace(
                run_id=run_id,
                target=target,
                item="TLS renegotiation on the admin listener",
                status=status,
                hypothesis="",
                reasoning="",
                evidence_seqs=seqs,
                evidence_files="", severity=None,
                check_id=check_id,
            )
        )

    record("twostand", "NET-twostand-tls", "vuln", "9")
    record("qa.twostand.example", "AGENT-second", "safe", "11")

    rows = isolated_dast.read_json(run_dir / "check_results.json")

    assert len(rows) == 2
    assert {row["check_id"] for row in rows} == {"NET-twostand-tls", "AGENT-second"}
