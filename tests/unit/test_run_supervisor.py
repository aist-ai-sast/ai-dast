"""
Run supervisor, after scan execution moved out of the gateway container.

The gateway no longer starts processes. It reserves capacity, publishes a launch request to the
file spool, and learns the outcome from the exit status the host runner records. These tests
cover that side of the split; the runner's own behaviour is in test_dast_runner.py and the
command it builds is in test_scan_launch.py.
"""

import functools
import json
import logging
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest
from dastlib import host_run_spool as spool, run_folder
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.gateway import (
    query_service as query_service_mod,
    stream_log as stream_log_mod,
    supervisor as run_supervisor,
    supervisor_recovery as supervisor_recovery_mod,
    supervisor_stream as supervisor_stream_mod,
)
from dastlib.integration_contract import DastRunState
from dastlib.observability import token_usage as token_usage_mod
from dastlib.run import session_registry as session_registry_mod
from dastlib.secret_scrub import ProjectRedactor
from dastlib.store import history_store
from dastlib.workflow.store import WorkflowStore

RUN_ONE = "1" * 32
RUN_TWO = "2" * 32
ORPHAN_DONE = "3" * 32
ORPHAN_ALIVE = "4" * 32


#: How long a case waits for the supervisor's own thread to reach a state. Generous rather than tight:
#: the suite runs distributed over every core, each worker spawning engine processes, so a bound that
#: held in a quiet serial run turns into an intermittent red under load — which is how
#: `test_a_published_run_settles_from_the_exit_status_the_runner_records` failed at four seconds.
_SETTLE_TIMEOUT = 30.0


def _wait_until(predicate, what):
    """Poll until `predicate` holds, and fail naming `what` rather than on the assertion after it."""
    deadline = time.monotonic() + _SETTLE_TIMEOUT
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"the supervisor never {what} within {_SETTLE_TIMEOUT}s")


def _fresh_run_supervisor(isolated_dast):
    """`dastlib.gateway.supervisor` is imported once per pytest session (its module-level run
    registry is a real process-lifetime singleton in production — see its `_reset_for_tests`
    docstring), so every test must reset it explicitly to avoid leaking a hung/finished run
    from a previous test."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    return runtime


def _start_v2(runtime, run_id, *, target="orbit-backend", policy=None, now="2026-07-20T00:00:00Z"):
    """Reserve capacity and publish one run, the way the admission service does."""
    run_supervisor.reserve_v2_run(
        run_id,
        integrator_public_id="pub-1",
        target=target,
        history_dir=runtime.layout.history_dir,
    )
    return run_supervisor.start_reserved_v2_run(
        run_id,
        target=target,
        trigger={"repository_key": "acme-backend", "type": "GIT_BRANCH", "ref": "main"},
        trigger_resolution={"resolved_commit": "a" * 40},
        parameters={},
        selection={"stand_id": "qa", "relation": "exact", "distance": 0},
        integrator_name="aist",
        autonomous_policy=policy or {},
        created_at=now,
        runs_dir=runtime.layout.runs_dir,
        history_db=runtime.history_db(),
        now=runtime.now,
        event_callback=lambda _line: None,
        terminal_callback=lambda _process_exit: DastRunState.SUCCEEDED,
    )


def _seed_running_row(runtime, run_id):
    """One published `integration_runs` row in the state a worker restart finds, through the table's
    owner, with the launch request that handed it to the host runner."""
    spool.write_launch_request(
        runtime.layout.runs_dir, run_id, target="orbit-backend", created_at="2026-07-20T00:00:00Z",
    )
    conn = runtime.open_connection()
    try:
        history_store.insert_integration_run(
            conn,
            run_id,
            integrator_public_id="pub-1",
            target="orbit-backend",
            tier="test",
            depth="light",
            status="running",
            created_at="2026-07-20T00:00:00Z",
            updated_at="2026-07-20T00:00:00Z",
        )
        conn.commit()
    finally:
        conn.close()


def _tool_use(command):
    return json.dumps(
        {
            "type": "assistant",
            "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {"command": command}}]},
        }
    )


def _line(*args, **kwargs):
    """The one line an event publishes, or None. Most events publish exactly one; a case that expects
    several calls the mapper directly and asserts the tuple."""
    published = stream_log_mod.map_stream_line(*args, **kwargs)
    assert len(published) <= 1, f"expected at most one line, got {published}"
    return published[0] if published else None


def test_a_platform_figure_in_an_unexpected_form_costs_its_own_line_and_not_the_live_stream(caplog):
    """One raising renderer ends the operator's live log for the rest of the run.

    `pump_live_stream` wraps the whole tail loop in `except Exception`, so a count the platform sends
    in a form this engine cannot read must cost that figure alone — and say so, because a recorded
    zero that nothing announced is indistinguishable from a session that genuinely spent nothing.
    """
    with caplog.at_level(logging.WARNING, logger="dast-runner"):
        published = _line(
            json.dumps(
                {"type": "result", "subtype": "success", "num_turns": "many", "total_cost_usd": "n/a"}
            )
        )

    assert published == "[INFO] session finished: success"
    announced = [record.getMessage() for record in caplog.records]
    assert [message for message in announced if "num_turns" in message and "'many'" in message]
    assert [message for message in announced if "total_cost_usd" in message and "'n/a'" in message]


def test_map_stream_line_emits_milestones_and_skipped_work(isolated_dast):
    _fresh_run_supervisor(isolated_dast)
    assert _line(json.dumps({"type": "system", "subtype": "init"})) == ("[INFO] autonomous session started")
    assert _line(json.dumps({"type": "result", "subtype": "success"})) == ("[INFO] session finished: success")
    assert _line(_tool_use("python3 dast/engine/dast_engine.py snapshot --stand qa --type light")) == "[INFO] run armed"
    assert (
        _line(
            _tool_use(
                "dast gate-degraded --run-id r --gate source-driven:source-pin "
                "--detail 'no prod credential'"
            )
        )
        == "[WARN] gate degraded, work skipped: source-driven:source-pin — no prod credential"
    )


def test_a_domain_outcome_is_not_read_out_of_the_stream(isolated_dast):
    """A verdict and a finding are announced once, by the owner that durably wrote them.

    The applicator publishes them as workflow events after its owner's write, and the only writer of
    the stream this mapper reads is a job session, whose contract forbids it from running those
    mutations. Reading them here too would announce the same fact twice.
    """
    _fresh_run_supervisor(isolated_dast)
    assert _line(_tool_use('dast check --run-id r --target h --item "x" --status vuln')) is None
    assert _line(_tool_use("dast set-finding r --file f.json")) is None
    assert _line(_tool_use("dast set-inconclusive-finding r --file f.json")) is None


def _tool_use_with_id(command, use_id):
    return json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "tool_use", "id": use_id, "name": "Bash", "input": {"command": command}},
                ]
            },
        }
    )


def _tool_result(use_id, *, is_error, content="…"):
    return json.dumps(
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": use_id, "is_error": is_error, "content": content},
                ]
            },
        }
    )


def test_the_reason_a_step_failed_survives_every_shape_the_platform_sends_a_result_in(isolated_dast):
    """The operator acts on the reason, not on the fact: a step that failed for a missing session and
    one that failed for a locked repository are the same WARN line without it. The platform sends a
    tool result's content as a bare string, as a list of blocks — typed, untyped or bare strings — or
    as a single object, and the reason has to survive every one: a shape that silently yields "" still
    publishes the line, just without the half an operator acts on.
    """
    reason = "DURABILITY GATE FAILED: repo unreachable"
    shapes = {
        "string": f"Exit code 1\n{reason}",
        "block list": [{"type": "text", "text": f"Exit code 1\n{reason}"}],
        # The platform does not always type a text part, and an untyped one still carries the
        # reason. Dropping that shape costs the operator the reason while still printing the line.
        "untyped list part": [{"text": f"Exit code 1\n{reason}"}],
        "bare string part": [f"Exit code 1\n{reason}"],
        "single object": {"text": f"Exit code 1\n{reason}"},
    }
    for index, (shape, content) in enumerate(shapes.items()):
        _fresh_run_supervisor(isolated_dast)
        counter = stream_log_mod.StreamCounters()
        use_id = f"tu-shape-{index}"
        assert _line(_tool_use_with_id("dast snapshot --stand qa --type light", use_id), counter) == "[INFO] run armed"

        published = _line(_tool_result(use_id, is_error=True, content=content), counter)

        assert published == f"[WARN] step did not complete: run armed — {reason}", shape


def test_a_step_that_fails_is_corrected_and_a_stated_fact_waits_for_its_result(isolated_dast):
    """Two different questions. A milestone says where the run has got to, so it goes out at issue —
    held to completion, the longest step in a perimeter run publishes nothing for tens of minutes. A
    line stating a fact about the run waits, so a command that then fails must not leave one standing."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    issued = _tool_use_with_id("dast snapshot --stand qa --type light", "tu-1")
    assert _line(issued, counter) == "[INFO] run armed"
    # With the reason the tool returned: a step that failed for a missing session and one that failed
    # for a locked repository are the same line without it, and they need different operator action.
    failed = _tool_result("tu-1", is_error=True, content="Exit code 1\nDURABILITY GATE FAILED: repo unreachable")
    assert _line(failed, counter) == (
        "[WARN] step did not complete: run armed — DURABILITY GATE FAILED: repo unreachable"
    )
    # A step that succeeds says nothing further: it already announced itself.
    _line(_tool_use_with_id("dast plan-build", "tu-2"), counter)
    assert _line(_tool_result("tu-2", is_error=False), counter) is None

    degraded = (
        "dast gate-degraded --run-id r --gate source-driven:source-pin --detail 'no prod credential'"
    )
    skipped = "gate degraded, work skipped: source-driven:source-pin — no prod credential"
    assert _line(_tool_use_with_id(degraded, "tu-3"), counter) is None
    assert _line(_tool_result("tu-3", is_error=False), counter) == f"[WARN] {skipped}"
    _line(_tool_use_with_id(degraded, "tu-4"), counter)
    assert _line(_tool_result("tu-4", is_error=True), counter) == (f"[WARN] step did not complete: {skipped} — …")


def test_a_result_for_a_call_that_held_nothing_publishes_nothing(isolated_dast):
    """Every `user` event is now walked block by block, where before this arm returned immediately.
    A resumed prompt carries string content, and a result whose call was never held is most of them."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    _line(_tool_use_with_id("dast snapshot --stand qa", "tu-held"), counter)

    assert _line(_tool_result("tu-never-issued", is_error=True), counter) is None
    assert (
        _line(json.dumps({"type": "user", "message": {"content": "resumed after a background task"}}), counter) is None
    )
    secret = "hunter2-not-a-real-password"
    assert (
        _line(
            json.dumps(
                {
                    "type": "user",
                    "message": {
                        "content": [
                            {"type": "tool_result", "tool_use_id": "tu-held", "is_error": False, "content": secret},
                        ]
                    },
                }
            ),
            counter,
        )
        is None
    )


def _narration(text, **attribution):
    return json.dumps(
        {
            "type": "assistant",
            **attribution,
            "message": {"content": [{"type": "text", "text": text}]},
        }
    )


def test_what_the_session_said_about_its_own_work_reaches_the_operator(isolated_dast):
    """The log page is where the operator watches a run, and the session's narration is what an
    interactive operator reads. Milestones alone omit the description of work in progress."""
    _fresh_run_supervisor(isolated_dast)

    assert (
        _line(_narration("Discovery done: two sample assets from three toy hosts. Now the external vantage."))
        == "[INFO] orchestrator: Discovery done: two sample assets from three toy hosts. Now the external vantage."
    )
    # A wave runs several runners at once, so a runner's sentence carries who said it and about what.
    assert _line(
        _narration(
            "Both toy bookmark checks reproduce byte-identically.",
            subagent_type="dast-check-runner",
            task_description="Regression: toy bookmark ownership",
        )
    ) == (
        "[INFO] dast-check-runner [Regression: toy bookmark ownership]: "
        "Both toy bookmark checks reproduce byte-identically."
    )
    # A closing summary is a page of text; the line says how much more it held rather than carrying it.
    long_block = _line(_narration("Run complete.\nfinding one\nfinding two"))
    assert long_block == "[INFO] orchestrator: Run complete. (+2 more lines)"


def _sidecar(workspace, run_id, base, payload):
    path = workspace.reports_dir / "perimeter" / f"{run_id}_{base}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_a_stored_finding_reaches_the_operator_from_the_ledger_that_recorded_it(isolated_dast):
    """The findings are what the run is for, and severity is what an operator acts on first.

    They arrive through `workflow_lines`, which mirrors the durable ledger the applicator writes once
    the report's owner has stored it — so a line an operator reads is a finding the run actually holds,
    and a report the store refused announces nothing.
    """
    from dastlib.domain import workflow_models as workflow_models_mod

    runtime = _fresh_run_supervisor(isolated_dast)
    runs_dir = str(runtime.layout.runs_dir)
    ledger_path = Path(run_folder.workflow_jobs_file(runs_dir, RUN_ONE))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    # Set at construction, not appended: `to_dict` excludes a field the model does not count as set,
    # and a list appended to its default is not one — `WorkflowStore.add_scope_relation` carries the
    # same warning about the same trap.
    ledger = workflow_models_mod.JobLedger(
        run_id=RUN_ONE,
        events=[
            workflow_models_mod.WorkflowEvent(
                event_id="ev-1",
                timestamp="2026-07-20T00:00:00Z",
                level="INFO",
                operation="finding-stored",
                message="curated finding stored: Medium — prod-vulnerable — qa.example.test — "
                "Toy bookmark label exposed to a different sample user (job report-1)",
            ),
        ],
    )
    ledger_path.write_text(json.dumps(ledger.model_dump(by_alias=True, exclude_unset=True)), encoding="utf-8")

    counter = stream_log_mod.StreamCounters()
    assert stream_log_mod.workflow_lines(runs_dir, RUN_ONE, counter) == (
        "[INFO] curated finding stored: Medium — prod-vulnerable — qa.example.test — "
        "Toy bookmark label exposed to a different sample user (job report-1)",
    )
    # Announced once. The reader polls the ledger on every tick of its loop, so a run's earlier
    # findings must not be re-announced on each pass.
    assert stream_log_mod.workflow_lines(runs_dir, RUN_ONE, counter) == ()


def test_a_command_line_that_cannot_be_split_costs_one_line_not_the_rest_of_the_run(isolated_dast):
    """An agent writes heredocs and payloads with an unbalanced quote. Splitting one raises, and the
    exception surfaced in the reader thread — which then published nothing at all for the rest of the
    run. The reader must tolerate an unbalanced command without losing later events."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    unsplittable = "dast gate-degraded --run-id r --gate connection --detail it's a quote"

    assert _line(_tool_use_with_id(unsplittable, "tu-x"), counter) is None
    assert _line(_tool_result("tu-x", is_error=False), counter) == ("[WARN] gate degraded, work skipped")
    # The next event still publishes: the reader survived.
    assert (
        _line(_tool_use("dast gate-degraded --run-id r --gate connection --detail 'protonvpn did not come up'"))
        == "[WARN] gate degraded, work skipped: connection — protonvpn did not come up"
    )


def test_the_mapper_reads_the_platform_field_spellings_each_event_carries(isolated_dast):
    """The mapper reads the stream's own field names, so a renamed field fails here instead of quietly
    publishing `orchestrator` for every runner and leaving the rate-limit state permanently unset.

    The events below are stated in the test, each spelled as the platform emits it — the field names are
    the coupling under test, so one renamed here (`subagent_type`, `rateLimitType`,
    `cache_read_input_tokens`, …) breaks this case. Every other mapper case is driven by events this suite
    writes; this one pins the spellings the operator log depends on.
    """
    events = [
        {"type": "system", "subtype": "init"},
        {
            "type": "assistant",
            "message": {"content": [{"type": "text", "text": (
                "Synthetic discovery: two sample assets from three example hosts. "
                "The sample inventory is ready for the next stage."
            )}]},
        },
        {
            "type": "system", "subtype": "task_started", "task_type": "local_agent",
            "description": "Subagent logging canary",
        },
        {
            "type": "assistant",
            "subagent_type": "dast-check-runner",
            "task_description": "Sample bookmark reads",
            "message": {"content": [{"type": "text", "text": (
                "Both toy bookmark checks completed. Recording the sample verdicts."
            )}]},
        },
        {
            "type": "system", "subtype": "task_notification", "status": "stopped",
            "summary": "Wait until sample bookmark rows are recorded",
        },
        {"type": "rate_limit_event", "rate_limit_info": {
            "status": "allowed_warning", "rateLimitType": "five_hour", "isUsingOverage": False}},
        {"type": "rate_limit_event", "rate_limit_info": {
            "status": "rejected", "rateLimitType": "five_hour", "isUsingOverage": True}},
        {
            "type": "system", "subtype": "permission_denied", "tool_name": "Bash",
            "message": "Permission to use Bash with command pkill -f serve.py has been denied.",
        },
        {
            "type": "result", "subtype": "error_during_execution", "num_turns": 7,
            "usage": {
                "input_tokens": 101, "output_tokens": 2345,
                "cache_creation_input_tokens": 6789, "cache_read_input_tokens": 123456,
            },
            "total_cost_usd": 1.25,
        },
    ]
    counter = stream_log_mod.StreamCounters()

    published = [
        line
        for event in events
        for line in stream_log_mod.map_stream_line(json.dumps(event), counter)
    ]

    assert published == [
        "[INFO] autonomous session started",
        "[INFO] orchestrator: Synthetic discovery: two sample assets from three example hosts. "
        "The sample inventory is ready for the next stage.",
        "[INFO] subagent started: Subagent logging canary",
        "[INFO] dast-check-runner [Sample bookmark reads]: Both toy bookmark checks "
        "completed. Recording the sample verdicts.",
        "[WARN] task stopped: Wait until sample bookmark rows are recorded",
        "[WARN] model rate limit: allowed_warning on the five_hour window",
        "[WARN] model rate limit: rejected on the five_hour window, spending overage",
        "[WARN] tool refused: Bash — Permission to use Bash with command pkill -f serve.py has been denied.",
        # All four invented usage counts must be rendered, including cached input.
        "[INFO] session finished: error_during_execution — 7 turns, in 101, out 2,345, "
        "cache-write 6,789, cache-read 123,456, $1.25",
    ]
    # The background command that ran beside the subagent publishes nothing, and the state the rate-limit
    # series reads is the one this stream left behind.
    assert counter.rate_limited is True


def test_a_turn_that_narrates_and_acts_keeps_both(isolated_dast):
    """A message carrying prose and then its tool call is the shape a session's own turn takes.
    Handled as narration alone, the call registered nothing to hold — so the line it was waiting to
    publish, and the correction if the step failed, were never published and the call went uncounted."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    both = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "Both toy bookmark checks completed. Recording the sample verdicts."},
                    {
                        "type": "tool_use",
                        "id": "tu-b",
                        "name": "Bash",
                        "input": {
                            "command": "dast gate-degraded --run-id r --gate connection "
                            "--detail 'protonvpn did not come up'"
                        },
                    },
                ]
            },
        }
    )

    assert stream_log_mod.map_stream_line(both, counter) == (
        "[INFO] orchestrator: Both toy bookmark checks completed. Recording the sample verdicts.",
    )
    # The held line belonged to the same event, so its result publishes it rather than nothing.
    assert _line(_tool_result("tu-b", is_error=False), counter) == (
        "[WARN] gate degraded, work skipped: connection — protonvpn did not come up"
    )

    probe_and_prose = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "Sweeping the remaining hosts."},
                    {"type": "tool_use", "id": "tu-c", "name": "Bash", "input": {"command": "curl -s https://x.test"}},
                ]
            },
        }
    )
    assert _line(probe_and_prose, counter) == ("[INFO] orchestrator: Sweeping the remaining hosts.")
    assert counter.calls == 1,"a probe call in a narrated turn still has to be counted"


def test_a_turn_that_narrates_and_reaches_a_milestone_publishes_both(isolated_dast):
    """The contract tells the run to narrate on entering a phase, and a phase entry issues a milestone
    command in the same message. Ranked against each other, one of the two was always lost."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    event = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "Phase 5: re-testing the prior findings."},
                    {"type": "tool_use", "id": "tu-m", "name": "Bash", "input": {"command": "dast plan-build r"}},
                ]
            },
        }
    )

    assert stream_log_mod.map_stream_line(event, counter) == (
        "[INFO] orchestrator: Phase 5: re-testing the prior findings.",
        "[INFO] check plan built",
    )


def test_two_calls_settled_by_one_result_event_both_publish(isolated_dast):
    """A wave records several verdicts from one message, and the platform may return their results
    together. Settling only the first left a verdict recorded and never published."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    two_calls = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tu-1",
                        "name": "Bash",
                        "input": {"command": "dast gate-degraded --run-id r --gate connection --detail 'one'"},
                    },
                    {
                        "type": "tool_use",
                        "id": "tu-2",
                        "name": "Bash",
                        "input": {
                            "command": "dast gate-degraded --run-id r --gate source-driven:source-pin --detail 'two'"
                        },
                    },
                ]
            },
        }
    )
    both_results = json.dumps(
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "tu-1", "is_error": False, "content": "recorded"},
                    {"type": "tool_result", "tool_use_id": "tu-2", "is_error": False, "content": "recorded"},
                ]
            },
        }
    )

    assert stream_log_mod.map_stream_line(two_calls, counter) == ()
    assert stream_log_mod.map_stream_line(both_results, counter) == (
        "[WARN] gate degraded, work skipped: connection — one",
        "[WARN] gate degraded, work skipped: source-driven:source-pin — two",
    )


def test_a_long_narration_and_a_long_item_are_clipped_to_one_readable_line(isolated_dast):
    """These bounds are what keeps a page of prose or a paragraph-long item from arriving as one entry,
    and they are the only limit on a line's length now that nothing shapes what may be published."""
    _fresh_run_supervisor(isolated_dast)

    narration = _line(_narration("word " * 200))
    assert narration.endswith("…")
    published = narration[len("[INFO] orchestrator: ") :]
    # The ellipsis is inside the bound rather than added past it, so a value re-cut to the same limit by
    # a later publisher is not trimmed a second time.
    assert len(published) == stream_log_mod._PROSE_CHARS

    skipped = _line(_tool_use(f"dast gate-degraded --run-id r --gate connection --detail '{'q' * 400}'"))
    assert skipped == (
        "[WARN] gate degraded, work skipped: connection — " + "q" * (stream_log_mod._DETAIL_CHARS - 1) + "…"
    )


def test_a_failed_step_reads_its_reason_from_either_result_shape(isolated_dast):
    """The platform sends a tool result as a string or as a list of text blocks. Read from one shape
    only, "why a step failed" comes out empty for every result sent in the other."""
    _fresh_run_supervisor(isolated_dast)
    blocks = json.dumps(
        {
            "type": "user",
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu-1",
                        "is_error": True,
                        "content": [{"type": "text", "text": "Exit code 1\nDURABILITY GATE FAILED: repo unreachable"}],
                    }
                ]
            },
        }
    )
    counter = stream_log_mod.StreamCounters()
    _line(_tool_use_with_id("dast snapshot --stand qa", "tu-1"), counter)

    assert _line(blocks, counter) == (
        "[WARN] step did not complete: run armed — DURABILITY GATE FAILED: repo unreachable"
    )


def _seed_transcript(runs_dir, run_id):
    """Publish one attributed model call through the host's usage writer for the gateway to read."""
    (runs_dir / run_id).mkdir(exist_ok=True)
    transcript = runs_dir / f"transcript-{run_id}.jsonl"
    transcript.write_text(
        json.dumps(
            {
                "type": "assistant",
                "timestamp": "2026-08-12T00:00:01Z",
                "message": {
                    "id": "m1",
                    "usage": {
                        "input_tokens": 3,
                        "output_tokens": 5,
                        "cache_read_input_tokens": 7,
                        "cache_creation_input_tokens": 0,
                    },
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="supervisor-test",
        facts=session_registry_mod.SessionUpdate(transcript=str(transcript)),
    )
    (runs_dir / run_id / "activity.jsonl").write_text(
        json.dumps({"ts": "2026-08-12T00:00:01Z", "agent": "main"}) + "\n", encoding="utf-8"
    )
    token_usage_mod.write(str(runs_dir), run_id)
    transcript.unlink()  # The gateway receives published usage, without the host's private transcript.
    # The seed has to actually be collectable, asserted here rather than by each caller: one of them
    # asserts the spend line is ABSENT, so a seed that attributes nothing — a renamed pointer, a changed
    # usage key, an activity stamp read in a different timezone — would pass it while proving nothing.
    assert stream_log_mod.spend_lines(str(runs_dir), run_id), "the seeded run publishes no spend"


def test_a_spend_failure_does_not_cost_the_run_its_terminal_state(isolated_dast, monkeypatch, tmp_path):
    """The spend lines are a reporting nicety published after the run's outcome is settled. Raised from
    before it, they would skip the callback that writes that outcome and leave a finished run recorded as
    `running` with its capacity slot held."""
    _fresh_run_supervisor(isolated_dast)
    log_path = tmp_path / "session.log"
    log_path.write_text("", encoding="utf-8")

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    settled = []
    run_id = "s" * 32
    # A run whose spend IS collectable, so the assertion below can tell the raise from a run that had
    # nothing to publish: `spend_lines` over an empty folder returns [] and raises nothing, and the
    # monkeypatch bites only while the caller resolves it as a module attribute.
    _seed_transcript(tmp_path, run_id)
    handle = run_supervisor._RunHandle(
        run_id,
        "pub-1",
        None,
        _Proc(),
        target="perimeter",
        terminal_callback=lambda status: settled.append(status) or DastRunState.SUCCEEDED,
    )
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda _runs_dir, _run_id: str(log_path))
    monkeypatch.setattr(supervisor_recovery_mod, "update_status", lambda *args, **kwargs: None)

    def _raise(*_args, **_kwargs):
        raise RuntimeError("the transcript vanished")

    monkeypatch.setattr(stream_log_mod, "spend_lines", _raise)

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    assert settled == ["finished"]
    assert handle.status == DastRunState.SUCCEEDED
    assert not [line for line in handle.log_lines if line.startswith("[INFO] model spend:")]


def test_a_stream_callback_failure_still_delivers_the_terminal_result(isolated_dast, monkeypatch, tmp_path):
    """The integrator event stream is descriptive; losing it cannot strand an already-ended run."""
    _fresh_run_supervisor(isolated_dast)
    log_path = tmp_path / "session.log"
    log_path.write_text("ignored\n", encoding="utf-8")

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    settled = []

    def fail_event(_line):
        raise RuntimeError("event database unavailable")

    handle = run_supervisor._RunHandle(
        "e" * 32,
        "pub-1",
        None,
        _Proc(),
        target="perimeter",
        event_callback=fail_event,
        terminal_callback=lambda status: settled.append(status) or DastRunState.SUCCEEDED,
    )
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda *_args: str(log_path))
    monkeypatch.setattr(supervisor_stream_mod, "tail_new_lines", lambda *_args: iter(("ignored",)))
    monkeypatch.setattr(stream_log_mod, "workflow_lines", lambda *_args: ("[INFO] state changed",))
    monkeypatch.setattr(stream_log_mod, "map_stream_line", lambda *_args: ())

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    assert settled == ["finished"]
    assert handle.status == DastRunState.SUCCEEDED


def test_a_terminal_callback_failure_always_releases_supervisor_capacity(isolated_dast, monkeypatch, tmp_path):
    """Even an unavailable terminal persistence path cannot retain the only in-process run slot/target lock."""
    runtime = _fresh_run_supervisor(isolated_dast)
    run_id = "f" * 32
    handle = run_supervisor.reserve_v2_run(
        run_id,
        integrator_public_id="pub-1",
        target="orbit-backend",
        history_dir=runtime.layout.history_dir,
    )
    log_path = tmp_path / "session.log"
    log_path.write_text("", encoding="utf-8")

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    def fail_terminal(_status):
        raise RuntimeError("terminal database unavailable")

    handle.proc = _Proc()
    handle.status = DastRunState.RUNNING
    handle.terminal_callback = fail_terminal
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda *_args: str(log_path))

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    assert handle.status == DastRunState.FAILED
    assert handle.lock_fd is None
    assert run_supervisor.has_active_run() is False


def test_a_rate_limited_session_says_so_once_and_says_when_it_resumes(isolated_dast):
    """A session waiting out a five-hour window looks exactly like a stuck one, and the platform
    repeats the state per model call — so the change is the news, not the state."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()

    def event(status, *, overage=False):
        return json.dumps(
            {
                "type": "rate_limit_event",
                "rate_limit_info": {"status": status, "rateLimitType": "five_hour", "isUsingOverage": overage},
            }
        )

    assert _line(event("allowed"), counter) is None
    # The window closing is worth a line, and it is not the run being blocked: counted as blocked, the
    # refusal that follows changes nothing and is never published — the one an operator has to see.
    assert _line(event("allowed_warning"), counter) == (
        "[WARN] model rate limit: allowed_warning on the five_hour window"
    )
    assert _line(event("allowed_warning"), counter) is None
    # Through the accessor the supervisor reads, not the key itself: that accessor is the supervisor's
    # only read, so asserting the key directly leaves the one line that carries the state to the metrics
    # series unexercised — a typo there reports every run as un-throttled with the whole suite green.
    assert stream_log_mod.rate_limited(counter) is False
    assert _line(event("rejected", overage=True), counter) == (
        "[WARN] model rate limit: rejected on the five_hour window, spending overage"
    )
    assert _line(event("rejected", overage=True), counter) is None
    assert stream_log_mod.rate_limited(counter) is True
    assert _line(event("allowed"), counter) == "[INFO] model rate limit cleared"
    assert stream_log_mod.rate_limited(counter) is False


def test_a_backend_that_only_refuses_calls_is_reported_until_it_answers_one(isolated_dast):
    """A compatible backend sends no rate-limit event: the client's repeated retry frames are all there is."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()

    def lines(kind, session, **fields):
        return stream_log_mod.map_stream_line(json.dumps({"type": kind, "session_id": session, **fields}), counter)

    def refused(session, error="rate_limit", status=429):
        return lines("system", session, subtype="api_retry", error=error, error_status=status)

    assert refused("a", error="server_error", status=500) == ()
    assert stream_log_mod.rate_limited(counter) is False
    assert refused("a") == (
        "[WARN] model backend refuses calls: rate_limit (HTTP 429); the session waits and repeats the call. "
        "If this outlasts the plan's limit, check the account's balance",)
    assert refused("b", error="overloaded", status=529) == ()
    assert stream_log_mod.rate_limited(counter) is True
    # Session a was killed while it waited and says nothing more; b's answer is what ends the refusal.
    assert lines("assistant", "b", message={"content": []}) == ("[INFO] model backend answers calls again",)
    assert stream_log_mod.rate_limited(counter) is False


def test_only_the_subagent_fan_out_and_the_tasks_that_failed_are_published(isolated_dast):
    """A run starts hundreds of background commands and about twenty subagents. Publishing every task
    buried the log; publishing none hid both the width of a wave and the tasks that never returned."""
    _fresh_run_supervisor(isolated_dast)

    def task(subtype, **fields):
        return json.dumps({"type": "system", "subtype": subtype, **fields})

    assert (
        _line(
            task(
                "task_started",
                task_type="local_agent",
                description="Regression: Django DEBUG fleet A",
            )
        )
        == "[INFO] subagent started: Regression: Django DEBUG fleet A"
    )
    assert (
        _line(
            task(
                "task_started",
                task_type="local_bash",
                description="Block until discovery finishes",
            )
        )
        is None
    )
    assert (
        _line(
            task(
                "task_notification",
                status="completed",
                summary="Arm the run snapshot",
            )
        )
        is None
    )
    assert (
        _line(
            task(
                "task_notification",
                status="stopped",
                summary="Channel 3 discovery sweep",
            )
        )
        == "[WARN] task stopped: Channel 3 discovery sweep"
    )


def test_interchangeable_probe_calls_are_counted_and_not_published(isolated_dast):
    """One identical line per tool call does not identify progress for a polling integrator.

    The count is kept for the reader's own heartbeat, which
    fires on elapsed time — a call counter cannot express liveness for a step that makes one call and
    occupies tens of minutes."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    emitted = [_line(_tool_use(f"curl -s https://example.test/{index}"), counter) for index in range(1, 101)]

    assert [line for line in emitted if line] == []
    assert counter.calls == 100
    assert _line("not json") is None


def test_a_refused_tool_call_is_published_to_the_integrator(isolated_dast):
    """A refusal is what a run of this shape dies of — the session loses the way it was taking its
    next step, narrates instead, and a headless session ends on a turn with no tool call. Before this
    it appeared only inside the final result event, after the run was already over."""
    _fresh_run_supervisor(isolated_dast)
    denial = {
        "type": "system",
        "subtype": "permission_denied",
        "tool_name": "Monitor",
        "message": "tail in '/tmp/extview.log' was blocked. For security, Claude Code may only ...",
    }

    # With the message: which call was refused is what decides whether the operator has to allow it.
    assert _line(json.dumps(denial)) == (
        "[WARN] tool refused: Monitor — tail in '/tmp/extview.log' was blocked. For security, Claude Code may only ..."
    )
    # The name is still admitted by shape, so a value that is not a tool name does not read as one.
    assert (
        _line(json.dumps({**denial, "tool_name": "rm -rf /etc; echo", "message": "denied"}))
        == "[WARN] a tool call was refused — denied"
    )


def test_a_help_invocation_publishes_no_milestone(isolated_dast):
    """`dast snapshot --help` runs nothing. Read as a step, it announced `run armed` for a run the
    engine had not recorded, and the integrator's next poll believed the scan had started."""
    _fresh_run_supervisor(isolated_dast)

    assert _line(_tool_use("dast snapshot --help 2>&1 | head -40")) is None
    assert _line(_tool_use("dast snapshot --run-id r --target t --type deep")) == "[INFO] run armed"
    # A `--help` in a LATER command of the same line says nothing about the first one, which really
    # ran: read past the separator, a real milestone is suppressed by a second command's flag.
    assert _line(_tool_use("dast snapshot --run-id r --target t --type deep ; dast audit --help")) == "[INFO] run armed"


def test_a_scenario_step_is_published_from_what_the_scenario_declares(isolated_dast):
    """A network run's first half-hour is its own steps, before anything the core publishes. The table
    is assembled from the registry, so this fails if the declaration or the assembly is removed."""
    _fresh_run_supervisor(isolated_dast)

    assert _line(_tool_use("dast perimeter-discover")) == "[INFO] asset discovery running"


def test_one_run_announces_one_session_start(isolated_dast):
    """The harness resumes a headless session when a background task it started completes, and each
    segment opens with its own init event. Published every time, one run reads as several starts."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    init = json.dumps({"type": "system", "subtype": "init"})

    emitted = [_line(init, counter) for _ in range(3)]

    assert emitted == ["[INFO] autonomous session started", None, None]


def test_starting_a_run_publishes_a_request_and_executes_nothing_in_the_gateway(isolated_dast, monkeypatch):
    """
    The gateway container has neither the credentials nor the capabilities to run a scan, and is
    the component exposed to the network. It must publish work, never spawn it.
    """
    runtime = _fresh_run_supervisor(isolated_dast)

    def _fail_if_launched(*_args, **_kwargs):
        msg = "the gateway must not start a process"
        raise AssertionError(msg)

    # Patched on `subprocess` itself rather than on an attribute of the module under test: the
    # supervisor imports no process machinery at all now, so a stub aimed at its own namespace would
    # be a stub of something absent, which intercepts nothing while the test still passes.
    monkeypatch.setattr(subprocess, "Popen", _fail_if_launched)

    handle = _start_v2(runtime, RUN_ONE)

    assert handle.status == "running"
    request = spool.read_launch_request(spool.launch_request_path(runtime.layout.runs_dir, RUN_ONE))
    assert request == {
        "version": 1,
        "run_id": RUN_ONE,
        "target": "orbit-backend",
        "created_at": "2026-07-20T00:00:00Z",
    }
    assert "argv" not in request, "the request must never carry a command"
    context_path = run_folder.integration_context_file(runtime.layout.runs_dir, RUN_ONE)
    with open(context_path, encoding="utf-8") as handle_file:
        assert json.load(handle_file)["selected_stand"]["stand_id"] == "qa"

    # Regression for H2: the run directory the gateway just created must be group-writable
    # (setgid + rwxrwx---) regardless of this process's umask, so the host runner — a
    # different uid sharing the deployment's spool group — can create exit.status and session
    # logs in it without a permission error.
    run_directory = run_folder.run_dir(runtime.layout.runs_dir, RUN_ONE)
    directory_mode = stat.S_IMODE(os.stat(run_directory).st_mode)
    assert directory_mode == (stat.S_ISGID | stat.S_IRWXU | stat.S_IRWXG)


def test_a_published_run_settles_from_the_exit_status_the_runner_records(isolated_dast):
    runtime = _fresh_run_supervisor(isolated_dast)
    _start_v2(runtime, RUN_ONE)

    log_path = run_supervisor._run_log_path(runtime.layout.runs_dir, RUN_ONE)
    with open(log_path, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps({"type": "system", "subtype": "init"}) + "\n")
        log_file.write(json.dumps({"type": "result", "subtype": "success"}) + "\n")
    spool.write_exit_status(runtime.layout.runs_dir, RUN_ONE, 0)

    # Terminal, not merely "not running": a run just started can still read `accepted`/`selecting`.
    _wait_until(lambda: DastRunState(run_supervisor.get_status(RUN_ONE)).terminal, "settled the run")

    assert run_supervisor.get_status(RUN_ONE) == DastRunState.SUCCEEDED
    lines, cursor = run_supervisor.get_logs(RUN_ONE)
    assert lines == ["[INFO] autonomous session started", "[INFO] session finished: success"]
    assert cursor == 2


def test_lines_written_as_the_process_ends_are_still_read(tmp_path):
    """The process writes its last line and ends just as the reader asks whether it is still running."""
    log = tmp_path / "session.log"
    log.write_text("", encoding="utf-8")

    class EndsWhenAsked:
        def poll(self):
            log.write_text("last line\n", encoding="utf-8")
            return 0

    assert [line for line in supervisor_stream_mod.tail_new_lines(log, EndsWhenAsked()) if line] == ["last line\n"]


def test_second_run_rejected_while_first_is_active_then_allowed_after(isolated_dast):
    runtime = _fresh_run_supervisor(isolated_dast)

    _start_v2(runtime, RUN_ONE)
    assert run_supervisor.has_active_run() is True

    with pytest.raises(run_supervisor.RunLockHeld):
        run_supervisor.reserve_v2_run(
            RUN_TWO,
            integrator_public_id="pub-1",
            target="orbit-backend",
            history_dir=runtime.layout.history_dir,
        )

    handle = run_supervisor.get_handle(RUN_ONE)
    with handle.lock:
        handle.status = DastRunState.SUCCEEDED
    with run_supervisor._ACTIVE_LOCK:
        run_supervisor._release_lock(handle.lock_fd)
        handle.lock_fd = None
    assert run_supervisor.has_active_run() is False

    _start_v2(runtime, RUN_TWO, now="2026-07-20T00:02:00Z")


def test_two_different_targets_reserve_concurrently_without_blocking_each_other(isolated_dast):
    """Unrelated targets hold their own locks, so only the SAME target collides."""
    runtime = _fresh_run_supervisor(isolated_dast)

    first = run_supervisor.reserve_v2_run(
        RUN_ONE,
        integrator_public_id="pub-1",
        target="orbit-backend",
        history_dir=runtime.layout.history_dir,
    )
    second = run_supervisor.reserve_v2_run(
        RUN_TWO,
        integrator_public_id="pub-1",
        target="orbit-frontend",
        history_dir=runtime.layout.history_dir,
    )

    assert first.target == "orbit-backend"
    assert second.target == "orbit-frontend"
    history_dir = runtime.layout.history_dir
    assert run_supervisor._lock_path(history_dir, "orbit-backend") != run_supervisor._lock_path(
        history_dir, "orbit-frontend")
    assert run_supervisor.has_active_run() is True


def test_two_targets_sharing_a_source_mirror_do_not_reserve_concurrently(isolated_dast):
    """Targets sharing a source mirror must retain exclusive ownership of its working tree.

    Phase 1 moves that tree to the ref its run is for and the pin then detaches it at the deployed
    commit, so a second run of a DIFFERENT target holding the same mirror moves it off the first run's
    pinned commit: both then report a pin they are not standing on, and the first run's white-box
    tracing reads the other one's revision. The count cap is a raisable operator knob
    (`dast_gateway_max_concurrent_runs`), so it is not what holds these two apart.
    """
    runtime = _fresh_run_supervisor(isolated_dast)
    shared = ("/srv/source-target/shared-application",)

    first = run_supervisor.reserve_v2_run(
        RUN_ONE,
        integrator_public_id="pub-1",
        target="orbit-backend",
        history_dir=runtime.layout.history_dir,
        source_mirrors=shared,
    )

    with pytest.raises(run_supervisor.RunLockHeld):
        run_supervisor.reserve_v2_run(
            RUN_TWO,
            integrator_public_id="pub-1",
            target="acme-frontend",
            history_dir=runtime.layout.history_dir,
            source_mirrors=shared,
        )

    # A target claiming a different mirror is unaffected: runs are bound by what they collide on.
    other = run_supervisor.reserve_v2_run(
        RUN_TWO,
        integrator_public_id="pub-1",
        target="camstack",
        history_dir=runtime.layout.history_dir,
        source_mirrors=("/srv/source-target/independent-application",),
    )

    assert first.target == "orbit-backend"
    assert other.target == "camstack"


def test_lock_path_sanitization_does_not_collide_distinct_target_ids(isolated_dast):
    """The lock filename's charset is a superset of `_IDENTITY_RE`, so "foo:bar" and "foo_bar" —
    both valid target ids — cannot map to one lock file."""
    runtime = _fresh_run_supervisor(isolated_dast)

    assert run_supervisor._lock_path(runtime.layout.history_dir, "foo:bar") != run_supervisor._lock_path(
        runtime.layout.history_dir, "foo_bar"
    )


def test_request_stop_writes_the_sentinel_the_runner_polls(isolated_dast):
    """
    The gateway records the intent; escalation to SIGTERM belongs to the runner, which owns the
    session's process group. The container cannot signal a host pid at all.
    """
    runtime = _fresh_run_supervisor(isolated_dast)
    _start_v2(runtime, RUN_ONE)

    assert run_supervisor.request_stop(RUN_ONE, runs_dir=runtime.layout.runs_dir) is True
    assert os.path.exists(run_folder.stop_sentinel_file(runtime.layout.runs_dir, RUN_ONE))
    assert run_supervisor.get_handle(RUN_ONE).stop_requested is True
    assert run_supervisor.request_stop("no-such-run", runs_dir=runtime.layout.runs_dir) is False


def test_cmd_request_stop_cli_writes_sentinel_for_a_fresh_process(isolated_dast):
    """`dast request-stop` runs in a fresh process with no in-memory handle at all — it must
    still work by writing the sentinel file directly (see cmd_request_stop's docstring)."""
    isolated_dast.run("init")
    run_id = "run-cli-stop"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True)

    result = isolated_dast.run("request-stop", run_id)
    assert "stop requested" in result.stdout
    assert (run_dir / ".stop-requested").exists()

    isolated_dast.run("request-stop", run_id)  # idempotent


def test_cmd_request_stop_cli_rejects_unknown_run(isolated_dast):
    isolated_dast.run("init")
    result = isolated_dast.run("request-stop", "no-such-run", check=False)
    assert result.returncode != 0
    assert "unknown run" in result.stdout


def test_gateway_defers_the_aws_session_gate_to_the_host(isolated_dast):
    """The gateway container is credential-less (no ~/.aws), so it cannot evaluate the AWS SSO
    session and does not gate on it: it always publishes the run and records
    aws_session_state="deferred". The real fail-closed AWS gate is the host scan session, which
    holds the operator's SSO session."""
    runtime = _fresh_run_supervisor(isolated_dast)
    # Even a fail-closed policy does not block the gateway handoff — the host gates it instead.
    handle = _start_v2(runtime, RUN_ONE, policy={"aws_session": {"on_unavailable": "fail"}})

    assert handle.status == "running"
    assert os.path.exists(spool.launch_request_path(runtime.layout.runs_dir, RUN_ONE))
    with open(run_folder.integration_context_file(runtime.layout.runs_dir, RUN_ONE), encoding="utf-8") as fh:
        assert json.load(fh)["aws_session_state"] == "deferred"


def test_a_session_reporting_success_does_not_settle_a_run_that_produced_nothing(isolated_dast):
    """The status the runner records comes from the run's artifacts — a delivered report and a passed
    audit. A headless session ends as soon as the model takes a turn without calling a tool, so one
    abandoned mid-phase reports `success`; taken as the verdict, an abandoned scan reads as a finished
    one. A run the runner had to SIGTERM after a stop request is answered by `stop_requested` first."""
    _fresh_run_supervisor(isolated_dast)

    class _FakeProc:
        returncode = 1

    class _Handle:
        stop_requested = False
        log_lines = ["[INFO] autonomous session started", "[INFO] session finished: success"]
        proc = _FakeProc()

    assert supervisor_stream_mod.final_status(_Handle()) == "error"


def test_reconcile_on_startup_settles_a_finished_orphan_from_its_log(isolated_dast):
    """A run that was `running` in the DB when this worker started, but which the runner had
    already finished — reconcile must settle it to the lifecycle the engine recorded, not assume
    failure just because nobody was watching when it happened. Its log is replayed for the same
    reason: an integrator polling `/logs` after a restart still sees what the run did."""
    runtime = _fresh_run_supervisor(isolated_dast)

    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, ORPHAN_DONE), exist_ok=True)
    with open(run_supervisor._run_log_path(runtime.layout.runs_dir, ORPHAN_DONE), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "system", "subtype": "init"}) + "\n")
        # The replay reads the run's coverage record the same way the live path does, which is the
        # contract stated where this reader is bound: replayed and live logs may not disagree about
        # what the run analysed. Passing no reader here keeps every other assertion below green.
        fh.write(_tool_use_with_id("dast record-coverage --run-id r", "u-cov") + "\n")
        fh.write(_tool_result("u-cov", is_error=False) + "\n")
        fh.write(json.dumps({"type": "result", "subtype": "success", "session_id": "orphan-job-session"}) + "\n")
    # Registered the way the runner registers a job session before launch, so the replay's closing line
    # names the job it served: an integrator reading `/logs` after a restart must not see one run's six
    # job sessions as six restarts of the run.
    session_registry_mod.register(
        runtime.layout.runs_dir,
        ORPHAN_DONE,
        session_id="orphan-job-session",
        facts=session_registry_mod.SessionUpdate(job_id="row-floor-AUTHZ-cross-tenant", attempt=1, phase="6"),
    )
    Path(run_folder.run_state_file(runtime.layout.runs_dir, ORPHAN_DONE)).write_text(
        json.dumps(
            {
                "run_id": ORPHAN_DONE,
                "phase": "8",
                "lifecycle": "completed_with_degradation",
                "terminal_outcome": {"report_ref": "generic-aist-report.json"},
                "coverage": {
                    "unit": "endpoint",
                    "discovered": 17,
                    "reachable": 3,
                    "analysed": 1,
                    "planned": 2,
                    "analysed_names": ["b-example-com"],
                    "beyond_plan_names": [],
                },
            }
        ),
        encoding="utf-8",
    )
    spool.write_exit_status(runtime.layout.runs_dir, ORPHAN_DONE, 0)
    _seed_running_row(runtime, ORPHAN_DONE)

    run_supervisor.reconcile_on_startup(
        runs_dir=runtime.layout.runs_dir,
        history_dir=runtime.layout.history_dir,
        history_db=runtime.history_db(),
        now=runtime.now,
    )

    assert run_supervisor.get_status(ORPHAN_DONE) == DastRunState.COMPLETED_WITH_DEGRADATION
    lines, cursor = run_supervisor.get_logs(ORPHAN_DONE)
    assert lines == [
        "[INFO] autonomous session started",
        "[INFO] endpoint coverage: 17 discovered, 3 reachable, 1 analysed of 2 planned — b-example-com",
        "[INFO] job row-floor-AUTHZ-cross-tenant finished: success",
    ]
    assert cursor == 3
    conn = runtime.open_connection()
    row = conn.execute("SELECT status FROM integration_runs WHERE run_id=?", (ORPHAN_DONE,)).fetchone()
    conn.close()
    assert row[0] == DastRunState.COMPLETED_WITH_DEGRADATION


def test_an_orphan_whose_runner_failed_stays_answerable_to_the_integrator(isolated_dast):
    """A run the previous worker left `running` whose runner then exited non-zero. Reconcile writes
    its state to `integration_runs`, and the integrator's status query reads that column back as a
    run state: a process outcome written there instead makes every `/status` on the run an error."""
    runtime = _fresh_run_supervisor(isolated_dast)
    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, ORPHAN_DONE), exist_ok=True)
    open(run_supervisor._run_log_path(runtime.layout.runs_dir, ORPHAN_DONE), "w", encoding="utf-8").close()
    spool.write_exit_status(runtime.layout.runs_dir, ORPHAN_DONE, 1)
    spool.write_launch_request(
        runtime.layout.runs_dir, ORPHAN_DONE, target="orbit-backend", created_at="2026-07-20T00:00:00Z",
    )
    conn = runtime.open_connection()
    history_store.insert_integration_run(
        conn, ORPHAN_DONE, integrator_public_id="pub-1", integrator_id="integrator-1", target="orbit-backend",
        tier="test", depth="light", status="running", correlation_id="corr-1",
        created_at="2026-07-20T00:00:00Z", updated_at="2026-07-20T00:00:00Z",
    )
    conn.commit()
    conn.close()

    run_supervisor.reconcile_on_startup(
        runs_dir=runtime.layout.runs_dir,
        history_dir=runtime.layout.history_dir,
        history_db=runtime.history_db(),
        now=runtime.now,
    )

    status = query_service_mod.get_run_status(runtime.history_db(), integrator_id="integrator-1", run_id=ORPHAN_DONE)
    assert status.status is DastRunState.FAILED
    assert run_supervisor.get_status(ORPHAN_DONE) is DastRunState.FAILED


def test_reconcile_on_startup_resumes_a_still_running_run_and_blocks_concurrency(isolated_dast):
    """
    A run the runner is still executing when this worker starts must keep counting as active, or
    a fresh POST /runs would be admitted alongside it. With execution outside this process,
    "still running" means the runner has not recorded an exit status yet.
    """
    runtime = _fresh_run_supervisor(isolated_dast)

    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, ORPHAN_ALIVE), exist_ok=True)
    with open(run_supervisor._run_log_path(runtime.layout.runs_dir, ORPHAN_ALIVE), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "system", "subtype": "init"}) + "\n")
    _seed_running_row(runtime, ORPHAN_ALIVE)

    run_supervisor.reconcile_on_startup(
        runs_dir=runtime.layout.runs_dir,
        history_dir=runtime.layout.history_dir,
        history_db=runtime.history_db(),
        now=runtime.now,
    )

    assert run_supervisor.get_status(ORPHAN_ALIVE) == "running"
    assert run_supervisor.has_active_run() is True
    with pytest.raises(run_supervisor.RunLockHeld):
        run_supervisor.reserve_v2_run(
            RUN_TWO,
            integrator_public_id="pub-1",
            target="orbit-backend",
            history_dir=runtime.layout.history_dir,
        )

    lines = _wait_until(lambda: run_supervisor.get_logs(ORPHAN_ALIVE)[0], "logged the session start")
    assert lines == ["[INFO] autonomous session started"]

    # The runner records a non-zero exit with no "session finished" line ever logged: an
    # unexplained exit reads as an error, never a silently-assumed success.
    spool.write_exit_status(runtime.layout.runs_dir, ORPHAN_ALIVE, 1)
    _wait_until(lambda: DastRunState(run_supervisor.get_status(ORPHAN_ALIVE)).terminal, "settled the run")
    assert run_supervisor.get_status(ORPHAN_ALIVE) == DastRunState.FAILED
    assert run_supervisor.has_active_run() is False


def test_the_raw_session_stream_is_excluded_from_the_durable_backup(isolated_dast):
    """`session.log` is the Claude session written verbatim, and the backup's destination is third-party
    storage.

    There is no capture-time seam on the way into this file, deliberately: the runner hands the child a file
    descriptor rather than a pipe so restarting the service cannot SIGPIPE a session that has been running for
    hours. So the file holds any command line a subagent ran with a credential on it, and the exclusion is what
    keeps it off the remote (rule `R10`).

    The filename comes from `host_run_spool`, which owns it, rather than being spelled again here — the
    exclusion has to name the file the runner actually writes, and a literal in this test could agree with the
    exclusion while both disagree with the code.
    """
    runtime = isolated_dast.load_runtime()
    excludes = Path(runtime.settings.backup_exclude_file).read_text(encoding="utf-8")
    patterns = [line.strip() for line in excludes.splitlines() if line.strip() and not line.strip().startswith("#")]

    assert patterns, "the exclusion file lists no patterns, so this case reads nothing"
    assert spool.RUN_LOG_FILENAME in patterns, (
        f"{spool.RUN_LOG_FILENAME!r} is not excluded from the durable backup, and the file "
        "states that everything not listed IS backed up"
    )
    assert "repair-staging" in patterns


def test_a_working_run_says_so_on_its_own_clock(isolated_dast, monkeypatch, tmp_path):
    """A tool call can remain active without emitting events. A heartbeat based only on call counts
    cannot show that the process is still running. The clock must run while the session is silent, so
    `_tail_new_lines` yields None between reads.
    """
    _fresh_run_supervisor(isolated_dast)
    log_path = tmp_path / "session.log"
    log_path.write_text("", encoding="utf-8")

    class _Proc:
        returncode = 0

        def __init__(self):
            self._polls = 0

        def poll(self):
            self._polls += 1
            return None if self._polls < 40 else 0

        def wait(self):
            return 0

    run_id = "r" * 32
    _seed_transcript(tmp_path, run_id)
    (tmp_path / run_id / "run-state.json").write_text(
        json.dumps({"run_id": run_id, "phase": "6", "updated_at": "2026-08-12T00:00:00"}), encoding="utf-8"
    )
    (tmp_path / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"target": "a.example.test", "item": "x", "status": "vuln"},
                {"target": "b.example.test", "item": "y", "status": "vuln"},
                {"target": "b.example.test", "item": "z", "status": "safe"},
            ]
        ),
        encoding="utf-8",
    )
    handle = run_supervisor._RunHandle(run_id, "pub-1", None, _Proc(), target="perimeter")
    clock = iter([0.0] + [float(step) * 120 for step in range(1, 200)])
    monkeypatch.setattr(run_supervisor.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(run_supervisor.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda _runs_dir, _run_id: str(log_path))
    monkeypatch.setattr(supervisor_recovery_mod, "update_status", lambda *args, **kwargs: None)

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    heartbeats = [line for line in handle.log_lines if line.startswith("[INFO] still working:")]
    assert heartbeats, "a run that is working published nothing while it worked"
    # And the closing figures reach the same log, from the transcript rather than a stored artifact —
    # which is what makes them available for a run that was stopped before it could store one.
    assert [line for line in handle.log_lines if line.startswith("[INFO] model spend:")]
    assert "min elapsed" in heartbeats[0]
    # Where the run has got to and what it has decided, both read from its own artifacts: a bare elapsed
    # time says only that the reader is alive, which is not what an operator is asking.
    assert "phase 6 — depth: floor, explore, discovery" in heartbeats[0]
    assert "verdicts 1 safe, 2 vuln" in heartbeats[0]


def test_heartbeat_derives_one_shot_progress_from_durable_activity_and_job_ledger(tmp_path):
    run_id = "p" * 32
    run_dir = tmp_path / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "activity.jsonl").write_text(json.dumps({"seq": 17, "tool": "Bash"}) + "\n", encoding="utf-8")
    (run_dir / "work" / "jobs.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "jobs": [
                    {
                        "job_id": "discovery",
                        "objective": "Research exact-version vulnerabilities and cross-layer chains",
                        "scope": ["https://qa.example.test/api"],
                        "status": "running",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    line = stream_log_mod.heartbeat_line(stream_log_mod.StreamCounters(), str(tmp_path), run_id, 300)

    assert "1 recorded shell actions (+1 since last update)" in line
    assert "last evidence seq 17" in line
    assert "phase jobs 0/1 settled (~0%)" in line
    assert (
        "active: Research exact-version vulnerabilities and cross-layer chains @ https://qa.example.test/api"
    ) in line


def test_heartbeat_says_what_the_run_has_spent_while_it_is_still_spending(tmp_path):
    """Usage remains visible while a job is active, including intervals without shell actions.

    Token categories are carried separately because they are priced separately.
    """
    from dastlib.run import session_registry as session_registry_mod

    run_id = "s" * 32
    run_dir = tmp_path / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "activity.jsonl").write_text(json.dumps({"seq": 3, "tool": "Bash"}) + "\n", encoding="utf-8")
    session_registry_mod.register(
        str(tmp_path),
        run_id,
        session_id="job-session",
        usage=session_registry_mod.SessionUsage(
            input=12, output=9_389, cache_read=32_504, cache_creation=40_735, calls=3
        ),
        facts=session_registry_mod.SessionUpdate(
            job_id="queue-report-1",
            attempt=1,
            phase="8",
            agent_type="dast-report-writer",
        ),
    )
    token_usage_mod.write(str(tmp_path), run_id)

    line = stream_log_mod.heartbeat_line(stream_log_mod.StreamCounters(), str(tmp_path), run_id, 300)

    assert "spend 3 calls (in 12, out 9,389, cache-write 40,735, cache-read 32,504)" in line


def test_the_heartbeat_refreshes_published_spend_on_an_interval_not_on_every_tick(tmp_path, monkeypatch):
    """Host publication can change between ticks; the gateway refreshes its sample on its own interval."""
    from dastlib.run import session_registry as session_registry_mod

    run_id = "i" * 32
    (tmp_path / run_id / "work").mkdir(parents=True)
    session_registry_mod.register(
        str(tmp_path),
        run_id,
        session_id="job-session",
        usage=session_registry_mod.SessionUsage(output=10, calls=1),
        facts=session_registry_mod.SessionUpdate(job_id="check-1", attempt=1, phase="6"),
    )
    token_usage_mod.write(str(tmp_path), run_id)
    reads = []
    real_read = token_usage_mod.read
    monkeypatch.setattr(
        token_usage_mod, "read", lambda runs_dir, rid: reads.append(rid) or real_read(runs_dir, rid)
    )

    counter = stream_log_mod.StreamCounters()
    first = stream_log_mod.heartbeat_line(counter, str(tmp_path), run_id, 300)
    assert "spend 1 calls (in 0, out 10," in first
    session_registry_mod.register(
        str(tmp_path), run_id, session_id="job-session", usage=session_registry_mod.SessionUsage(output=10, calls=1)
    )
    token_usage_mod.write(str(tmp_path), run_id)
    cached = stream_log_mod.heartbeat_line(counter, str(tmp_path), run_id, 400)
    assert "spend 1 calls (in 0, out 10," in cached
    assert len(reads) == 1, "the figure was reread inside its own refresh interval"

    refreshed = stream_log_mod.heartbeat_line(counter, str(tmp_path), run_id, 900)
    assert "spend 2 calls (in 0, out 20," in refreshed
    assert len(reads) == 2, "the figure was never refreshed past the interval"


def test_five_minute_heartbeat_is_not_suppressed_by_other_published_events(isolated_dast, monkeypatch, tmp_path):
    _fresh_run_supervisor(isolated_dast)
    log_path = tmp_path / "session.log"
    log_path.write_text(
        "\n".join(
            json.dumps(
                {
                    "type": "assistant",
                    "message": {"content": [{"type": "text", "text": f"working on surface {index}"}]},
                }
            )
            for index in range(12)
        )
        + "\n",
        encoding="utf-8",
    )

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    run_id = "h" * 32
    _seed_transcript(tmp_path, run_id)
    handle = run_supervisor._RunHandle(run_id, "pub-1", None, _Proc(), target="perimeter")
    clock = iter([0.0] + [float(step) * 120 for step in range(1, 100)])
    monkeypatch.setattr(run_supervisor.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda _runs_dir, _run_id: str(log_path))
    monkeypatch.setattr(supervisor_recovery_mod, "update_status", lambda *args, **kwargs: None)

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    narration = [line for line in handle.log_lines if "working on surface" in line]
    heartbeats = [line for line in handle.log_lines if line.startswith("[INFO] still working:")]
    assert len(narration) == 12
    assert heartbeats, "other published events suppressed the fixed-cadence heartbeat"


def test_failed_one_shot_activity_is_published_once_without_waiting_for_heartbeat(tmp_path):
    run_id = "b" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "activity.jsonl").write_text(
        "\n".join(
            (
                json.dumps({"seq": 1, "job_id": "discovery", "exit_code": 1, "description": "grep with no match"}),
                json.dumps(
                    {
                        "seq": 2,
                        "job_id": "discovery",
                        "exit_code": 127,
                        "output_signals": ["binary-absent"],
                        "description": "query the assigned advisory source",
                    }
                ),
            )
        )
        + "\n",
        encoding="utf-8",
    )
    counter = stream_log_mod.StreamCounters()

    assert stream_log_mod.activity_alert_lines(str(tmp_path), run_id, counter) == (
        "[WARN] job discovery: shell action failed at evidence seq 2 (binary-absent) — "
        "query the assigned advisory source",
    )
    assert stream_log_mod.activity_alert_lines(str(tmp_path), run_id, counter) == ()


def test_a_kill_for_memory_is_published_without_calling_the_command_failed(tmp_path):
    """The killed process may have been a neighbouring session's, so the row's own command can be sound."""
    run_id = "c" * 32
    (tmp_path / run_id).mkdir()
    (tmp_path / run_id / "activity.jsonl").write_text(
        json.dumps({"seq": 3, "job_id": "secrets", "exit_code": 0, "memory_killed": True}) + "\n", encoding="utf-8")

    (line,) = stream_log_mod.activity_alert_lines(str(tmp_path), run_id, stream_log_mod.StreamCounters())

    assert line.startswith("[WARN] job secrets:") and "lack of memory" in line and "failed" not in line


def test_the_reader_gives_each_run_record_to_the_phrase_that_reports_it(isolated_dast, monkeypatch, tmp_path):
    """The readers the reader thread binds have the same shape — same signature, same bound run — and are
    told apart only by which artifact they read. Swapped, the deferred phrases resolve to "" and the
    operator silently loses every coverage figure, every per-step cost and every job name from the log
    page, which is their whole view of a two-hour run. Nothing else in this suite drives that wiring: the
    tests for those phrases call the mapper directly and supply their own reader.
    """
    _fresh_run_supervisor(isolated_dast)
    run_id = "c" * 32
    (tmp_path / run_id).mkdir()
    (tmp_path / run_id / "run-state.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "phase": "5",
                "updated_at": "2026-08-12T00:00:00",
                "coverage": {
                    "unit": "endpoint",
                    "discovered": 17,
                    "reachable": 3,
                    "analysed": 2,
                    "planned": 2,
                    "analysed_names": ["b-example-com"],
                    "beyond_plan_names": [],
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / run_id / "token-usage.json").write_text(
        json.dumps(
            {
                "last_closed_phase": {
                    "phase": "5",
                    "at": "2026-08-12T00:10:00",
                    "calls": 12,
                    "tokens": 120000,
                    "share_percent": 33,
                },
            }
        ),
        encoding="utf-8",
    )
    session_registry_mod.register(
        str(tmp_path),
        run_id,
        session_id="job-session",
        facts=session_registry_mod.SessionUpdate(job_id="row-floor-AUTHZ-cross-tenant", attempt=1, phase="6"),
    )
    log_path = tmp_path / "session.log"
    log_path.write_text(
        "\n".join(
            [
                _tool_use_with_id("dast record-coverage --run-id r", "u-cov"),
                _tool_result("u-cov", is_error=False),
                _tool_use_with_id("dast state-set --run-id r --phase 6", "u-state"),
                _tool_result("u-state", is_error=False),
                json.dumps({"type": "result", "subtype": "success", "session_id": "job-session"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    handle = run_supervisor._RunHandle(run_id, "pub-1", None, _Proc(), target="perimeter")
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda _runs_dir, _run_id: str(log_path))
    monkeypatch.setattr(supervisor_recovery_mod, "update_status", lambda *args, **kwargs: None)

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    assert (
        "[INFO] endpoint coverage: 17 discovered, 3 reachable, 2 analysed of 2 planned — b-example-com"
        in handle.log_lines
    )
    assert "[INFO] step 5 done — regression — 12 model calls, 120k tokens (33% of run so far)" in handle.log_lines
    assert "[INFO] job row-floor-AUTHZ-cross-tenant finished: success" in handle.log_lines


def test_a_degraded_gate_is_published_as_a_warning_with_its_name(isolated_dast):
    """A run that skipped work it was asked for must say so in the stream the integrator polls;
    otherwise a smaller run is indistinguishable from a clean one. With the reason, because an expired
    session needs an operator and a policy that declines the source does not."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    issued = _tool_use_with_id(
        "dast gate-degraded abc --gate network:route53-asset-source-login "
        "--detail 'aws sts failed: token expired, and no operator exists in an unattended run'",
        "tu-3",
    )
    assert _line(issued, counter) is None
    assert _line(_tool_result("tu-3", is_error=False), counter) == (
        "[WARN] gate degraded, work skipped: network:route53-asset-source-login — "
        "aws sts failed: token expired, and no operator exists in an unattended run"
    )

    # A CORE gate too. The published name is drawn from a closed set, so a set built from the scenarios
    # alone drops the two the core declares and publishes "work skipped" naming no permission.
    core = _tool_use_with_id("dast gate-degraded abc --gate connection --detail 'protonvpn did not come up'", "tu-4")
    assert _line(core, counter) is None
    assert _line(_tool_result("tu-4", is_error=False), counter) == (
        "[WARN] gate degraded, work skipped: connection — protonvpn did not come up"
    )


def test_a_gate_name_the_scenarios_do_not_declare_is_not_echoed(isolated_dast):
    """The gateway serves this text and holds no credentials to redact it, so the name is published
    only when it is one the scenarios themselves declare."""
    _fresh_run_supervisor(isolated_dast)
    counter = stream_log_mod.StreamCounters()
    _line(_tool_use_with_id("dast gate-degraded abc --gate ../../etc/passwd", "tu-4"), counter)
    assert _line(_tool_result("tu-4", is_error=False), counter) == ("[WARN] gate degraded, work skipped")


def test_a_quoted_or_equals_joined_flag_value_still_names_what_it_names(isolated_dast):
    """An agent writes `--gate=x` or quotes the value, and `CLAUDE.md` tells it to batch calls into one
    command line. Read by splitting on whitespace, those spellings dropped the name and published the
    anonymous phrase, which is a line an operator cannot act on."""
    _fresh_run_supervisor(isolated_dast)
    for command, detail in (
        ('dast gate-degraded abc --gate "network:route53-asset-source-login" --detail "no session"', " — no session"),
        ("dast gate-degraded abc --gate=network:route53-asset-source-login", ""),
    ):
        counter = stream_log_mod.StreamCounters()
        _line(_tool_use_with_id(command, "tu-q"), counter)
        assert _line(_tool_result("tu-q", is_error=False), counter) == (
            "[WARN] gate degraded, work skipped: network:route53-asset-source-login" + detail
        )
    counter = stream_log_mod.StreamCounters()
    _line(
        _tool_use_with_id("dast gate-degraded abc --gate=connection --detail='no route'", "tu-s"),
        counter,
    )
    assert _line(_tool_result("tu-s", is_error=False), counter) == (
        "[WARN] gate degraded, work skipped: connection — no route"
    )


def test_a_stop_stays_a_stop_however_the_session_ended(isolated_dast):
    """A stop is what the caller asked for, so it is what the terminal record says — whether the session
    wound down cleanly through its results path or the runner had to SIGTERM it. Reporting the clean case
    as `finished` would settle it as `succeeded`, and the operator who pressed stop would have nothing
    separating a completed plan from one abandoned after the first wave. What a stopped run PRODUCED is a
    different question, answered by `admission._finalize_run`, which reads its audited report."""
    _fresh_run_supervisor(isolated_dast)

    class _CleanProc:
        returncode = 0

    class _Killed:
        returncode = -15

    class _Handle:
        stop_requested = True
        log_lines = []
        proc = _CleanProc()

    class _KilledHandle(_Handle):
        proc = _Killed()

    class _Unstopped(_Handle):
        stop_requested = False

    assert supervisor_stream_mod.final_status(_Handle()) == "stopped"
    assert supervisor_stream_mod.final_status(_KilledHandle()) == "stopped"
    assert supervisor_stream_mod.final_status(_Unstopped()) == "finished"


def test_the_reader_mirrors_a_workflow_transition_into_the_run_s_log_once(isolated_dast, tmp_path, monkeypatch):
    """The mirroring has to happen THROUGH the reader: without it the ledger's events never reach the
    integration log page, and the last transition a run writes is the failure an operator waits for.
    """
    _fresh_run_supervisor(isolated_dast)
    log_path = tmp_path / "session.log"
    log_path.write_text("", encoding="utf-8")

    class _Proc:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    run_id = "w" * 32
    _seed_transcript(tmp_path, run_id)
    store = WorkflowStore(str(tmp_path), redactor=ProjectRedactor((), ()))
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="lead",
            phase="7",
            objective="Confirm the authorization lead",
            agent_contract="research",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "worker-a", job_id="lead")
    store.fail(run_id, "lead", claimed.claim_token, {"error": "the dependency was down"})
    handle = run_supervisor._RunHandle(run_id, "pub-1", None, _Proc(), target="perimeter")
    monkeypatch.setattr(run_supervisor, "_run_log_path", lambda _runs_dir, _run_id: str(log_path))
    monkeypatch.setattr(supervisor_recovery_mod, "update_status", lambda *args, **kwargs: None)

    run_supervisor._reader_thread(
        handle,
        runs_dir=str(tmp_path),
        history_db=None,
        now=lambda: "2026-08-12T00:00:00Z",
    )

    mirrored = [line for line in handle.log_lines if "Confirm the authorization lead" in line]
    assert [line for line in mirrored if line.startswith("[ERROR]")]
    # Once per event across every tick and the post-loop pass, or the page repeats the same failure.
    assert len(mirrored) == len({line for line in mirrored})
    assert sum("work failed" in line for line in mirrored) == 1
    # A queued job must remain distinguishable from work that actually started.
    assert sum("work queued (not started)" in line for line in mirrored) == 1


def test_a_job_sessions_end_line_names_the_job_it_served(isolated_dast, tmp_path):
    """One run is many sessions, and the log is read to tell what a run is doing.

    A session's completion must identify its job so it cannot be mistaken for a run restart.
    The registry written before launch supplies that identity.
    """
    _fresh_run_supervisor(isolated_dast)
    runs_dir = tmp_path / "runs"
    run_id = "2026-08-25_qa_deep_perimeter"
    (runs_dir / run_id).mkdir(parents=True)
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="job-session",
        facts=session_registry_mod.SessionUpdate(job_id="row-floor-AUTHZ-cross-tenant", attempt=1, phase="6"),
    )
    job_reader = functools.partial(stream_log_mod.session_job, str(runs_dir), run_id)
    ended = json.dumps({"type": "result", "subtype": "success", "session_id": "job-session", "num_turns": 12})

    assert _line(ended, None, None, None, job_reader) == (
        "[INFO] job row-floor-AUTHZ-cross-tenant finished: success — 12 turns"
    )

    # A session the registry does not name still reports its own ending: the line is the run's liveness
    # signal, and dropping it for a missing registry row would hide the end of the run itself.
    unregistered = json.dumps({"type": "result", "subtype": "success", "session_id": "not-registered"})
    assert _line(unregistered, None, None, None, job_reader) == "[INFO] session finished: success"
