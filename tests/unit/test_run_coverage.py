"""How much of its surface a run analysed, from the scenario that counts it to the four consumers.

The operator's question is "there were 1700 endpoints, 180 alive, 12 checked — which 12?", and the answer
has to reach the export envelope, its copy on disk, the log an operator reads and the metrics endpoint. Each
test below asserts the numbers and the names arrive at one of those, and the last asserts that a scenario
counting no surface changes none of them.
"""

import argparse
import functools
import json
import os
from pathlib import Path

from dastlib import aist_export as aist_export_mod, host_run_spool as spool, observability, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.check_result_models import RecordedCheckResults
from dastlib.gateway import stream_log as stream_log_mod
from dastlib.observability import logs as logs_mod, metrics as metrics_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_state as plan_state_mod, run_state_mutations
from dastlib.scenarios import registry as scenarios_registry
from dastlib.scenarios.network import assets as assets_mod
from dastlib.workflow import facts as facts_mod

from tests.conftest import network_services_spec as _network_spec

#: A perimeter whose numbers all differ, so a consumer reading the wrong field is visible.
_POOL = [f"h{index}.example.com" for index in range(17)]
_REACHABLE = [{"name": "a.example.com"}, {"name": "b.example.com"}, {"name": "c.example.com"}]
_PLANNED = [{"name": "a.example.com"}, {"name": "b.example.com"}]
#: `b` was planned and analysed, `a` planned and not reached, `c` the agent picked up on its own.
_VERDICTS = RecordedCheckResults.from_list([
    {"check_id": "NET-b-example-com-network-services", "status": "safe", "asset": "b.example.com"},
    {"check_id": "agent-41", "status": "vuln", "asset": "c.example.com"},
    {"check_id": "AUTH-1", "status": "safe", "asset": ""},
]).rows
_RECORD = {
    "unit": "endpoint",
    "discovered": 17,
    "reachable": 3,
    "analysed": 2,
    "planned": 2,
    "analysed_names": ["b.example.com", "c.example.com"],
    "beyond_plan_names": ["c.example.com"],
}


def _write_perimeter(workspace_dir, pool=True, view=True, ledger=True):
    """The three artifacts the recon branch writes, addressed by the owner both it and the reader use.

    Composed here instead, the fixture would state the reader's own path back to it — which is how a reader
    that opened a directory no writer writes to passed every test while reporting a discovered count of zero.
    """
    os.makedirs(assets_mod.recon_dir(str(workspace_dir)), exist_ok=True)
    if pool:
        Path(assets_mod.pool_file(str(workspace_dir))).write_text(
            json.dumps({"all": _POOL, "domains": _POOL, "ips": []})
        )
    if view:
        Path(assets_mod.external_view_file(str(workspace_dir))).write_text(
            json.dumps({"endpoints": _REACHABLE, "candidates": 40})
        )
    if ledger:
        Path(assets_mod.coverage_ledger_file(str(workspace_dir))).write_text(
            json.dumps({"selected": _PLANNED, "pool": 17})
        )


def _coverage_record(workspace_dir, verdicts=_VERDICTS):
    return scenarios_registry.resolve("network").coverage(
        _network_spec(), workspace_dir=str(workspace_dir), verdicts=verdicts
    )


def _write_run_state(runs_dir, run_id, coverage=None):
    """One run's state on disk, with or without a coverage record."""
    os.makedirs(run_folder.run_dir(runs_dir, run_id), exist_ok=True)
    state = plan_models_mod.RunState.model_validate({"version": 1, "run_id": run_id})
    if coverage is not None:
        state.coverage = plan_models_mod.SurfaceCoverage.model_validate(coverage)
    with open(run_folder.run_state_file(runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump(state.model_dump(by_alias=True, exclude_unset=True), handle)


def test_the_scenario_counts_the_perimeter_and_names_what_the_agent_added(tmp_path):
    """`analysed` is this run's verdicts, not the coverage ledger's history, and the surplus over the plan is
    named separately — that is the "including any it decided to check" half of the question. A verdict
    about no endpoint must not inflate the count."""
    _write_perimeter(tmp_path)

    record = _coverage_record(tmp_path)

    assert (record.unit, record.discovered, record.reachable) == ("endpoint", 17, 3)
    assert (record.analysed, record.planned) == (2, 2)
    assert record.analysed_names == ["b.example.com", "c.example.com"]
    assert record.beyond_plan_names == ["c.example.com"]


def test_a_run_that_died_before_recon_finished_still_reports_the_pool_it_found(tmp_path):
    """The case the numbers are most wanted for. An absent artifact contributes zero rather than refusing, so
    a run that got as far as the asset pool still says how large the surface was."""
    _write_perimeter(tmp_path, view=False, ledger=False)

    # No verdicts either: a run that never reached the waves recorded none.
    record = _coverage_record(tmp_path, verdicts=())

    assert (record.discovered, record.reachable, record.analysed, record.planned) == (17, 0, 0, 0)


def test_the_export_envelope_and_its_copy_on_disk_carry_the_coverage(isolated_dast):
    """The production envelope carries the same coverage record as its metadata source."""
    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    _write_run_state(runs_dir, "run-cov", _RECORD)

    envelope, errors = aist_export_mod.assemble_curated_envelope(
        "run-cov", runs_dir=runs_dir, reports_dir=isolated_dast.reports_dir
    )
    metadata = aist_export_mod.compute_run_metadata("run-cov", runs_dir=runs_dir)

    # The envelope is what leaves the host, so the assertion is on the envelope's own key.
    assert errors == []
    assert envelope["dast_run_metadata"]["coverage"]["analysed_names"] == ["b.example.com", "c.example.com"]
    assert metadata.coverage["unit"] == "endpoint"
    assert metadata.coverage["discovered"] == 17
    assert metadata.coverage["analysed"] == 2
    assert metadata.coverage["analysed_names"] == ["b.example.com", "c.example.com"]
    assert metadata.coverage["beyond_plan_names"] == ["c.example.com"]


def test_the_metrics_endpoint_publishes_the_counts_and_never_a_name(isolated_dast, monkeypatch):
    """An endpoint name as a label value is one series per host, retained after the host leaves the perimeter
    — the cardinality failure that degrades the whole store. The counts publish; the names are joined from the
    JSON or the log by `run_id`."""
    progress = metrics_mod.RunProgress()
    progress.coverage_unit = "endpoint"
    progress.coverage = {"discovered": 17, "reachable": 3, "analysed": 2, "planned": 2}
    monkeypatch.setattr(metrics_mod, "read_run_progress", lambda *args, **kwargs: progress)
    collector = metrics_mod.RunTreeCollector(
        str(isolated_dast.history_dir / "runs"), phases=("2",), check_statuses=("vuln",), steps=("audit",)
    )

    family = next(f for f in collector.collect() if f.name == "dast_run_coverage")

    assert {s.labels["stage"]: s.value for s in family.samples} == {
        "discovered": 17.0,
        "reachable": 3.0,
        "analysed": 2.0,
        "planned": 2.0,
    }
    assert all(sample.labels["unit"] == "endpoint" for sample in family.samples)
    assert not any("example" in value for s in family.samples for value in s.labels.values())


def test_the_integrator_log_line_reports_the_coverage_once_the_command_has_written_it(tmp_path):
    """The phrase is deferred: read when the command is issued it would report the previous record or none.
    The names come from the run's own recorded artifact rather than from the stream, which is what keeps the
    credential-less gateway from copying a free-form substring.

    Driven through the reader the gateway actually binds, against the file the run actually writes — the
    deferral is only worth anything if the read happens on the far side of the command.
    """
    runs_dir = str(tmp_path / "runs")
    run_id = "f" * 32
    reader = functools.partial(stream_log_mod.recorded_coverage, runs_dir, run_id)
    counter = stream_log_mod.StreamCounters()
    issue = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "call-1",
                        "input": {"command": f"python dast_engine.py record-coverage {run_id}"},
                    }
                ]
            },
        }
    )
    result = json.dumps(
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "call-1", "is_error": False}]}}
    )
    # Nothing recorded while the command is in flight, written by the time its result lands — the sequence
    # a real run produces.
    _write_run_state(runs_dir, run_id)

    at_issue = stream_log_mod.map_stream_line(issue, counter, reader)
    _write_run_state(runs_dir, run_id, _RECORD)
    (line,) = stream_log_mod.map_stream_line(result, counter, reader)

    assert at_issue == ()
    assert "endpoint coverage: 17 discovered, 3 reachable, 2 analysed of 2 planned" in line
    assert "b.example.com, c.example.com" in line
    assert "beyond the plan: c.example.com" in line


def test_the_gateway_publishes_no_name_it_cannot_vouch_for():
    """A coverage record's names are asset names assembled from an agent-supplied `--check-id`, which nothing
    validates — so a value that is not one means the record is malformed rather than an asset that was
    analysed, and it is dropped rather than published. A malformed count reads as zero rather than raising,
    for a second reason: an exception here escapes the reader loop and leaves the run with no supervisor."""
    published = stream_log_mod._published_coverage(
        lambda: {
            "unit": "endpoint",
            "discovered": "not a number",
            "reachable": 3,
            "analysed": 2,
            "planned": 2,
            "analysed_names": ["e1.example.com", "AWS_SECRET=wxyz1234 leaked here", "../../etc/passwd"],
            "beyond_plan_names": ["e1.example.com"],
        }
    )

    assert "e1.example.com" in published
    assert "leaked" not in published and "passwd" not in published
    assert "0 discovered" in published
    # A unit that is not a word publishes nothing at all rather than a line labelled with it.
    assert stream_log_mod._published_coverage(lambda: {**_RECORD, "unit": "endpoint; DROP TABLE"}) == ""


def test_a_failed_recording_names_the_step_rather_than_a_record_it_did_not_write():
    """The deferred phrase reports what the command wrote, so a failure must not resolve it."""
    counter = stream_log_mod.StreamCounters()
    issue = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "call-2",
                        "input": {"command": "python dast_engine.py record-coverage run-cov"},
                    }
                ]
            },
        }
    )
    failure = json.dumps(
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "call-2", "is_error": True}]}}
    )

    stream_log_mod.map_stream_line(issue, counter, lambda: dict(_RECORD))
    published = stream_log_mod.map_stream_line(failure, counter, lambda: dict(_RECORD))

    assert published == ("[WARN] step did not complete: recording surface coverage",)


def test_record_coverage_answers_the_operators_question_end_to_end(isolated_dast, capsys):
    """The question in the operator's own numbers: 1700 endpoints found, 180 reachable, 12 checked — and
    which 12, including the two the agent added to a plan of 10. The command writes them to the run state and
    prints them, which is where an operator looks up what was checked."""
    runtime = isolated_dast.load_runtime()
    runs_dir = runtime.layout.runs_dir
    workspace = str(runtime.layout.operator_workspace_dir)
    os.makedirs(assets_mod.recon_dir(workspace), exist_ok=True)
    Path(assets_mod.pool_file(workspace)).write_text(
        json.dumps({"all": [f"h{index}.example.com" for index in range(1700)]})
    )
    Path(assets_mod.external_view_file(workspace)).write_text(
        json.dumps({"endpoints": [{"name": f"e{index}.example.com"} for index in range(180)]})
    )
    Path(assets_mod.coverage_ledger_file(workspace)).write_text(
        json.dumps({"selected": [{"name": f"e{index}.example.com"} for index in range(10)]})
    )

    run_id = "b" * 32
    _write_run_state(runs_dir, run_id)
    os.makedirs(os.path.dirname(run_folder.run_file(runs_dir, run_id, "snapshot", "baseline.json")), exist_ok=True)
    with open(run_folder.run_file(runs_dir, run_id, "snapshot", "baseline.json"), "w") as handle:
        json.dump({"run_id": run_id, "target": "perimeter-demo"}, handle)
    with open(run_folder.check_results_file(runs_dir, run_id), "w") as handle:
        json.dump(
            [{"check_id": f"NET-e{index}", "status": "safe", "asset": f"e{index}.example.com"} for index in range(12)]
            # An endpoint the run explicitly did not test is not a checked one.
            + [{"check_id": "NET-e99", "status": "not-tested", "asset": "e99.example.com"}],
            handle,
        )

    # Logging configured onto a stream, the way `test_observability` does: unconfigured, structlog writes
    # through its own printer and the record cannot be read back at all.
    observability.configure(
        service="dast-test",
        env={},
        layout=runtime.layout,
        org={"logging": {"target": "stream", "config": logs_mod.BUILTIN_CONFIG}},
    )
    status = run_state_mutations.cmd_record_coverage(
        argparse.Namespace(run_id=run_id),
        runs_dir=runs_dir,
        load_spec=lambda _name: _network_spec(),
        operator_workspace_dir=workspace,
    )

    assert status == 0
    written = capsys.readouterr()
    assert "1700 discovered, 180 reachable, 12 analysed of 10 planned" in written.out
    assert "e11.example.com" in written.out
    assert "beyond the plan: e10.example.com, e11.example.com" in written.out
    # journald is where the requirement puts the names, so the record's own fields are asserted rather
    # than the fact that a record was emitted. `analysed_names=sorted(beyond_plan_names)` would pass
    # everything else in this file.
    record = next(
        json.loads(line) for line in written.err.splitlines() if line.strip().startswith("{") and "run.coverage" in line
    )
    assert record["code"] == "RUN_COVERAGE"
    assert (record["unit"], record["discovered"], record["reachable"], record["analysed"]) == (
        "endpoint",
        1700,
        180,
        12,
    )
    assert len(record["analysed_names"]) == 12 and record["analysed_names"][0] == "e0.example.com"
    assert record["beyond_plan_names"] == ["e10.example.com", "e11.example.com"]
    recorded = json.loads(Path(run_folder.run_state_file(runs_dir, run_id)).read_text())["coverage"]
    assert (recorded["discovered"], recorded["reachable"], recorded["analysed"]) == (1700, 180, 12)
    assert len(recorded["analysed_names"]) == 12
    assert recorded["beyond_plan_names"] == ["e10.example.com", "e11.example.com"]

    # The metrics endpoint reads the state a command wrote, which is the join nothing else asserts: a
    # renamed key or stage publishes no samples on every real run and every other test stays green.
    spool.write_launch_request(runs_dir, run_id, target="perimeter-demo", created_at="2026-08-14T00:00:00Z")
    progress = metrics_mod.read_run_progress(runs_dir, steps=("audit",))
    assert progress.coverage_unit == "endpoint"
    assert progress.coverage == {"discovered": 1700, "reachable": 180, "analysed": 12, "planned": 10}


def test_the_command_refuses_a_run_whose_target_it_cannot_load(isolated_dast, capsys):
    """A missing spec is a refusal with a non-zero status, not a run recorded as having analysed nothing:
    the second reads as a measured surface of zero, which is a different claim."""
    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    _write_run_state(runs_dir, "c" * 32)

    status = run_state_mutations.cmd_record_coverage(
        argparse.Namespace(run_id="c" * 32),
        runs_dir=runs_dir,
        load_spec=lambda _name: None,
        operator_workspace_dir="/nonexistent",
    )

    assert status == 3
    assert "not found/invalid" in capsys.readouterr().err


def test_the_command_succeeds_and_records_nothing_for_a_scenario_that_counts_no_surface(isolated_dast, capsys):
    """Unconditional in the contract, so it must not fail on a scenario with nothing to count — otherwise
    every caller has to know which scenarios have a surface."""
    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    run_id = "d" * 32
    _write_run_state(runs_dir, run_id)

    status = run_state_mutations.cmd_record_coverage(
        argparse.Namespace(run_id=run_id),
        runs_dir=runs_dir,
        load_spec=lambda _name: targets_mod.TargetSpec.from_mapping({"scenario_type": "blackbox"}),
        operator_workspace_dir="/nonexistent",
    )

    assert status == 0
    assert "counts no surface" in capsys.readouterr().out
    assert "coverage" not in json.loads(Path(run_folder.run_state_file(runs_dir, run_id)).read_text())


def test_a_measurement_holds_until_a_verdict_it_did_not_count_is_recorded(isolated_dast):
    """What tells a later dispatch whether to measure again — including for a scenario that counts no
    surface, whose record stays empty. Without it the stage cannot tell an answer that still holds from one
    that does not, and either repeats on every dispatch or misses a verdict recorded after it."""
    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    run_id = "e" * 32
    _write_run_state(runs_dir, run_id)
    results = Path(run_folder.check_results_file(runs_dir, run_id))
    results.write_text(json.dumps([{"check_id": "AUTH-1", "status": "safe"}]), encoding="utf-8")
    measure = functools.partial(
        run_state_mutations.cmd_record_coverage,
        argparse.Namespace(run_id=run_id),
        runs_dir=runs_dir,
        load_spec=lambda _name: targets_mod.TargetSpec.from_mapping({"scenario_type": "blackbox"}),
        operator_workspace_dir="/nonexistent",
    )

    def current():
        # Through the facts a dispatch refreshes from, which is where the coverage stage reads it.
        return facts_mod.initial(runs_dir, run_id).coverage_current

    def record(row):
        results.write_text(json.dumps([*json.loads(results.read_text(encoding="utf-8")), row]), encoding="utf-8")

    before = current()
    measure()
    after = current()
    record({"check_id": "UPLOAD-1", "status": "not-tested"})
    untested = current()
    record({"check_id": "IDOR-1", "status": "vuln"})
    moved = current()

    assert (before, after, untested, moved) == (False, True, True, False)


def test_a_partial_record_survives_the_snapshot_that_rewrites_the_run_state(isolated_dast):
    """The pool and the reachable set are known in the recon phases, before `snapshot` writes this file at
    all — so without the carry-forward the numbers are erased for exactly the run that died early."""
    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    _write_run_state(runs_dir, "run-early", {"unit": "endpoint", "discovered": 17, "reachable": 3})

    reinitialised = plan_state_mod.initialise_run_state(runs_dir, "run-early", target="perimeter")

    assert reinitialised["coverage"]["discovered"] == 17
    assert reinitialised["coverage"]["reachable"] == 3


def test_a_scenario_that_counts_no_surface_reaches_none_of_the_consumers(isolated_dast, tmp_path):
    """`None`, not a record of zeros: zeros state that a run analysed none of a surface, where the truth is
    that there is no enumerable surface to be a fraction of. Every consumer then omits the section."""
    for scenario_type in ("blackbox", "source-driven"):
        scenario = scenarios_registry.resolve(scenario_type)
        assert scenario.coverage(_network_spec(), workspace_dir=str(tmp_path), verdicts=_VERDICTS) is None

    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    _write_run_state(runs_dir, "run-none")

    assert aist_export_mod.compute_run_metadata("run-none", runs_dir=runs_dir).coverage == {}
    assert metrics_mod.read_run_progress(runs_dir, steps=("audit",)).coverage_unit == ""
    assert stream_log_mod._published_coverage(lambda: {}) == ""
