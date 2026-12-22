"""A call the engagement guard refused is in the trail as refused, and no reader takes it for a command that ran."""

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from dastlib import run_folder
from dastlib.findings import audit_runtime, run_insights, transcript_reader
from dastlib.message_blocks import ToolName
from dastlib.reporting import findings as reporting_findings
from dastlib.store import db_schema, indexing

ENGINE_ROOT = str(Path(__file__).resolve().parents[2])
RUN_ID = "run-refused"


def _trail(tmp_path):
    runs_dir = tmp_path / "runs"
    (runs_dir / RUN_ID).mkdir(parents=True)
    rows = [
        {"seq": 1, "agent": "a1", "command": "curl -s https://app.example.com/",
         "evidence_file": "evidence/auto/0001.txt"},
        {"seq": 2, "agent": "a1", "command": "curl -s https://go.example.com/", "evidence_file": None,
         "source": "refused-before-execution"},
    ]
    Path(run_folder.activity_log_file(str(runs_dir), RUN_ID)).write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    connection = sqlite3.connect(":memory:")
    db_schema.apply_schema(connection, project_root=ENGINE_ROOT)
    indexing._insert_activity_rows(str(runs_dir), connection, RUN_ID)
    return str(runs_dir), connection


def test_the_index_keeps_which_rows_never_ran_and_the_audit_cites_only_those_that_did(tmp_path):
    runs_dir, connection = _trail(tmp_path)

    assert connection.execute("SELECT seq, source FROM activity ORDER BY seq").fetchall() == [
        (1, ""), (2, "refused-before-execution")]
    assert audit_runtime._logged_sequence_numbers(connection, RUN_ID) == {1}
    assert run_insights.agent_index(runs_dir, RUN_ID).agent_probes == {"a1": [1]}


def test_the_run_report_lists_only_the_commands_that_ran(tmp_path):
    from dastlib.reporting import run_data

    _runs_dir, connection = _trail(tmp_path)

    assert [row[0] for row in run_data.executed_activity_rows(connection, RUN_ID)] == [1]


def test_a_report_step_citing_a_refused_call_shows_no_command(tmp_path):
    runs_dir, connection = _trail(tmp_path)

    step = SimpleNamespace(from_seqs=["1", "2"])

    [(_step, logged)] = reporting_findings._logged_steps(connection, RUN_ID, runs_dir, [step])

    assert [row.seq for row in logged] == [1]


def test_a_monitor_call_is_a_shell_call_the_transcript_reconciliation_counts(tmp_path):
    transcript = tmp_path / "session.jsonl"
    blocks = [
        {"type": "tool_use", "id": "toolu_bash", "name": "Bash", "input": {"command": "curl -s https://a.example"}},
        {"type": "tool_use", "id": "toolu_mon", "name": "Monitor", "input": {"command": "tail -f scan.log"}},
        {"type": "tool_use", "id": "toolu_read", "name": "Read", "input": {"file_path": "/x"}},
    ]
    transcript.write_text(json.dumps({"type": "assistant", "timestamp": "2026-12-22T10:00:00Z",
                                      "message": {"content": blocks}}) + "\n", encoding="utf-8")

    calls = transcript_reader.shell_calls(str(transcript))

    assert [(call.tool_use_id, call.tool) for call in calls] == [
        ("toolu_bash", ToolName.BASH), ("toolu_mon", ToolName.MONITOR)]


def test_the_placeholder_plan_a_run_is_created_with_leaves_its_floor_unknown_not_empty(tmp_path):
    """Phase 0 writes a plan with empty sections before `plan-build` ran: read as built, it would hold the run
    to no floor at all; read through a spec, to every tier's rows. Neither is what the run owed."""
    from dastlib import kernel
    from dastlib.run import plan_persistence, run_state_store

    runs_dir = tmp_path / "runs"
    (runs_dir / RUN_ID / "plan").mkdir(parents=True)
    kernel.jdump(run_folder.check_plan_file(str(runs_dir), RUN_ID), run_state_store.initial_check_plan(RUN_ID))

    assert run_insights.floor_check_ids(str(runs_dir), RUN_ID) is None
    # A plan written before plans carried `built_at` still holds rows, so it still reads as built.
    kernel.jdump(run_folder.check_plan_file(str(runs_dir), RUN_ID), {"floor": [{"id": "FLOOR-1", "skill": "auth"}]})
    assert plan_persistence.load_built_plan(str(runs_dir), RUN_ID) is not None
    assert run_insights.floor_check_ids(str(runs_dir), RUN_ID) == ("FLOOR-1",)
