"""Behaviour of the logging configuration and of the metrics read off the run tree."""

import datetime
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import types
import urllib.error
import urllib.request
from argparse import Namespace
from pathlib import Path

import dast_engine
import prometheus_client
import prometheus_client.registry as prometheus_registry
import pytest
import yaml
from dastlib import (
    host_run_spool as spool,
    layout as layout_mod,
    observability,
    report_tree,
    run_folder,
)
from dastlib.domain import plan_models
from dastlib.domain.plan_models import CHECK_STATUSES, RUN_STEPS
from dastlib.domain.run_phases import PHASES
from dastlib.observability import listener as listener_mod, logs as logs_mod, metrics as metrics_mod
from dastlib.run import plan_state, run_state_mutations
from dastlib.scenarios import registry as scenarios_registry

REPO_ROOT = Path(__file__).resolve().parents[2]
SECRET = "s3cr3t-account-password"


@pytest.fixture(autouse=True)
def _restore_logging():
    """Put the root logger back, so one case's configuration is not the next one's starting state."""
    root = logging.getLogger()
    previous = list(root.handlers), root.level
    yield
    root.handlers[:] = previous[0]
    root.setLevel(previous[1])


def _installation(tmp_path, monkeypatch, *, logging_block=None, creds=None):
    """An installation to configure against: its layout, its organisation mapping, its credentials."""
    project_root = tmp_path / "project"
    (project_root / "dast" / "config").mkdir(parents=True)
    org = {}
    if creds is not None:
        creds_path = tmp_path / "creds.json"
        creds_path.write_text(creds, encoding="utf-8")
        org["creds_path"] = str(creds_path)
    if logging_block is not None:
        org["logging"] = logging_block
    org_path = project_root / "dast" / "config" / "org.yaml"
    org_path.write_text(yaml.safe_dump(org), encoding="utf-8")
    # The redactor resolves the organisation file from the ambient environment, so both readers have
    # to be pointed at the same file for the case to describe one installation.
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org_path))
    layout = layout_mod.resolve_project_layout({"DAST_PROJ": str(project_root)})
    return layout, org


def _stream_block():
    return {"target": "stream", "config": logs_mod.BUILTIN_CONFIG}


def _emitted(capsys):
    """Every record this process wrote to stderr, parsed."""
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.strip()]


def test_a_credential_in_an_event_field_is_redacted_and_the_event_says_so(tmp_path, monkeypatch, capsys):
    """The value is in a FIELD, not in the message: an event carries its values in a mapping, so a
    redactor applied to the rendered message alone would publish this one."""
    layout, org = _installation(
        tmp_path,
        monkeypatch,
        logging_block=_stream_block(),
        creds=json.dumps({"account": {"password": SECRET, "email": "tester@example.test"}}),
    )
    assert observability.configure(service="dast-engine", env={}, layout=layout, org=org) == "applied"

    observability.get_logger().info("auth.succeeded", authorization=f"Bearer {SECRET}")

    record = _emitted(capsys)[-1]
    assert SECRET not in json.dumps(record)
    assert record["redaction"] == "applied"
    # The identifier beside it is evidence, not a secret, and survives.
    assert record["event"] == "auth.succeeded"


def test_configuring_fails_when_a_present_credential_store_cannot_be_read(tmp_path, monkeypatch):
    """The check is on the redactor's status, not on whether a filter was attached: a redactor built
    without the store keeps its two shape patterns and skips the exact-value comparison entirely, so a
    filter is present and the credentials it exists to remove go through."""
    layout, org = _installation(
        tmp_path,
        monkeypatch,
        logging_block=_stream_block(),
        creds="{ this is not json",
    )
    with pytest.raises(observability.LoggingConfigRejected):
        observability.configure(service="dast-engine", env={}, layout=layout, org=org)


def test_a_clone_that_declares_no_credential_store_still_configures(tmp_path, monkeypatch, capsys):
    """A fresh organisation has no store, and every event says so rather than reading as scrubbed."""
    layout, org = _installation(tmp_path, monkeypatch, logging_block=_stream_block())
    assert observability.configure(service="dast-engine", env={}, layout=layout, org=org) == "unavailable"

    observability.get_logger().info("cli.command", cmd="targets")
    assert _emitted(capsys)[-1]["redaction"] == "unavailable"


def test_a_name_outside_the_allowed_list_is_refused(tmp_path, monkeypatch):
    """Every dotted name that ``dictConfig`` can resolve is refused, including nested names."""
    unsafe_blocks = (
        {"formatters": {"json": {"()": "tests.evil.formatter"}}},
        {"filters": {"drop": {"()": "tests.evil.filter"}}},
        {"handlers": {"null": {"()": "tests.evil.handler"}}},
        {"handlers": {"null": {"class": "tests.evil.Handler"}}},
        {"handlers": {"null": {"class": "logging.NullHandler", "stream": "ext://tests.evil.stream"}}},
        # A formatter's own `class`, which `dictConfig` resolves too — the position a check keyed on an
        # enumerated list of positions left out.
        {"formatters": {"json": {"class": "tests.evil.Formatter"}}},
        # Nested, so the check cannot depend on the depth a name happens to sit at today.
        {"handlers": {"null": {"class": "logging.NullHandler", "filters": [{"()": "tests.evil.nested"}]}}},
    )
    for index, block in enumerate(unsafe_blocks):
        config = {**logs_mod.BUILTIN_CONFIG}
        for section, entries in block.items():
            config[section] = {**config.get(section, {}), **entries}
        layout, org = _installation(
            tmp_path / str(index),
            monkeypatch,
            logging_block={"target": "null", "config": config},
        )
        with pytest.raises(observability.LoggingConfigRejected) as refusal:
            observability.configure(service="dast-engine", env={}, layout=layout, org=org)
        assert "tests.evil" in str(refusal.value)


def test_an_installation_with_no_logging_block_gets_the_built_in_configuration(tmp_path, monkeypatch, capsys):
    """The built-in default is what keeps a clone with no organisation file logging at all, and it
    discards: nothing may reach the streams the activity hook captures."""
    layout, org = _installation(
        tmp_path,
        monkeypatch,
        creds=json.dumps({"account": {"password": SECRET}}),
    )
    assert observability.configure(service="dast-engine", env={}, layout=layout, org=org) == "applied"

    root = logging.getLogger()
    assert [type(handler) for handler in root.handlers] == [logging.NullHandler]
    observability.get_logger().info("cli.command", cmd="targets", token=SECRET)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_an_unset_target_leaves_the_engine_cli_silent_on_both_streams(isolated_dast, monkeypatch):
    """The activity hook joins stdout and stderr of every command into the run's evidence, so a record
    on either stream reaches a verdict and a published report."""
    monkeypatch.delenv("DAST_LOG_TARGET", raising=False)
    env = {key: value for key, value in isolated_dast.env.items() if key != "DAST_LOG_TARGET"}
    isolated_dast.env.clear()
    isolated_dast.env.update(env)

    result = isolated_dast.run("targets", "list")

    assert result.stderr == ""
    assert "cli.command" not in result.stdout


def test_an_event_from_a_thread_carries_the_run_it_belongs_to(tmp_path, monkeypatch, capsys):
    """Context variables are not inherited by a thread started later, and the gateway does a run's
    work in exactly such threads — so the run is bound inside the thread."""
    layout, org = _installation(tmp_path, monkeypatch, logging_block=_stream_block())
    observability.configure(service="dast-gateway", env={}, layout=layout, org=org)

    def work():
        observability.bind_run("run-in-a-thread")
        observability.get_logger().info("run.running")

    worker = threading.Thread(target=work)
    worker.start()
    worker.join()

    record = _emitted(capsys)[-1]
    assert record["run_id"] == "run-in-a-thread"
    assert record["service"] == "dast-gateway"


def _write_run(runs_dir, run_id, *, updated_at, phase, steps=(), statuses=()):
    """A run folder, with its state written through the model that owns the artifact's field names.

    The collector reads `updated_at`, `phase` and `<step>_done` off the artifact by name, and the model
    is what names them — so the names it reads are asserted to be DECLARED fields of `RunState` rather
    than merely present in this fixture's output. Measured, not assumed: `ArtifactModel` allows extra
    keys, so passing a renamed field as a keyword stores it as an extra and every round trip through
    construction stays green. Asking the model which fields it declares is what actually turns red.
    """
    (runs_dir / run_id).mkdir(parents=True)
    declared = set(plan_models.RunState.model_fields)
    assert {"updated_at", "phase", *(f"{step}_done" for step in steps)} <= declared, (
        "the run state's field names moved; the metrics collector reads them by name and would report "
        "a run that never advances"
    )
    state = plan_models.RunState(
        run_id=run_id,
        updated_at=updated_at,
        phase=phase,
        **{f"{step}_done": True for step in steps},
    )
    (runs_dir / run_id / "run-state.json").write_text(
        json.dumps(state.model_dump(by_alias=True, exclude_unset=True)), encoding="utf-8"
    )
    if statuses:
        rows = [{"item": f"check-{index}", "status": status} for index, status in enumerate(statuses)]
        (runs_dir / run_id / "check_results.json").write_text(json.dumps(rows), encoding="utf-8")


def _samples(collector, name):
    for metric in collector.collect():
        if metric.name == name:
            return {tuple(sorted(sample.labels.items())): sample.value for sample in metric.samples}
    raise AssertionError(f"{name} was not collected")


def _collector(runs_dir):
    return metrics_mod.RunTreeCollector(str(runs_dir), phases=PHASES, check_statuses=CHECK_STATUSES, steps=RUN_STEPS)


def _publish_to_spool(runs_dir, run_id):
    """Mark a run as executing the way the gateway does — a launch request and no exit status yet."""
    spool.write_launch_request(str(runs_dir), run_id, target="perimeter", created_at="2026-08-11T10:00:00Z")


def _arm_network_gate(runs_dir, run_id, *, mode):
    """Phase 0's immutable spec copy lets a gate resolve before the Phase 2 snapshot exists.

    The launch record goes beside it because `mode` is what decides who may settle a gate: a policy for
    the unattended run, the operator in person for the attended one.
    """
    path = Path(run_folder.workflow_launch_spec_file(str(runs_dir), run_id))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"name": "probe-estate", "scenario_type": "network"}), encoding="utf-8")
    Path(run_folder.workflow_launch_file(str(runs_dir), run_id)).write_text(
        json.dumps({"run_id": run_id, "target": "probe-estate", "scenario_type": "network", "mode": mode}),
        encoding="utf-8",
    )


def _epoch(stamp):
    """A run artifact's stamp as unix time. Written out here rather than taken from the collector, so
    the assertion is a value and not the code under test restated."""
    return datetime.datetime.fromisoformat(stamp).astimezone().timestamp()


def _run_gauge(name):
    service, environment = logs_mod.identity()
    return prometheus_registry.REGISTRY.get_sample_value(name, {"service": service, "environment": environment})


def test_a_throttled_run_is_reported_until_the_last_one_resumes():
    """The gauge carries no run label, because a run id is unbounded cardinality — so it answers whether
    ANY run is waiting. One reader thread clearing its own state must not report a concurrent run, still
    waiting out its window, as making progress."""
    metrics_mod.record_run_rate_limited("run-a", True)
    metrics_mod.record_run_rate_limited("run-b", True)
    assert _run_gauge("dast_run_rate_limited") == 1.0

    metrics_mod.record_run_rate_limited("run-a", False)
    assert _run_gauge("dast_run_rate_limited") == 1.0, "run-b is still waiting out its window"

    metrics_mod.record_run_rate_limited("run-b", False)
    assert _run_gauge("dast_run_rate_limited") == 0.0

    before = _run_gauge("dast_run_last_event_timestamp_seconds") or 0.0
    metrics_mod.record_run_log_event()
    assert _run_gauge("dast_run_last_event_timestamp_seconds") > before


def test_the_metrics_endpoint_reports_the_findings_the_run_has_stored(tmp_path):
    """What the run is for, as a series an alert can fire on: a run in its reporting phase with no
    graded finding, or one whose findings are all inconclusive, is otherwise indistinguishable from a
    clean one until a person opens the reports."""
    runs_dir, reports_dir = tmp_path / "runs", tmp_path / "reports"
    run_id = "f" * 32
    _write_run(runs_dir, run_id, updated_at="2026-08-16T10:00:00", phase="8")
    _publish_to_spool(runs_dir, run_id)
    program = reports_dir / "perimeter"
    program.mkdir(parents=True)
    for base, payload in (
        (f"{run_id}_debug-dump", {"severity": {"label": "High", "score": 7.5}}),
        # Authored lower-case: one grade, however its writer capitalised it.
        (f"{run_id}_s3-params", {"severity": {"label": "medium", "score": 5.3}}),
        (f"{run_id}_turn-advisories{report_tree.INCONCLUSIVE_SUFFIX}", {"severity_estimate": "Medium"}),
        (f"{run_id}_no-grade", {"title": "an author left the grade out"}),
        (f"{run_id}_off-vocabulary", {"severity": {"label": "Sev-2"}}),
        ("2026-07-16_external_deep_perimeter_older", {"severity": {"label": "Critical", "score": 9.1}}),
    ):
        (program / f"{base}.json").write_text(json.dumps(payload), encoding="utf-8")
    # A payload this process cannot read is its own fact, not an author's omission.
    (program / f"{run_id}_truncated.json").write_text("{", encoding="utf-8")
    # And an inconclusive report is told apart by the key only it carries: this one's filename says nothing.
    (program / f"{run_id}_lead.json").write_text(
        json.dumps({"title": "a lead", "severity_estimate": "Low"}), encoding="utf-8"
    )

    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=PHASES,
        check_statuses=CHECK_STATUSES,
        steps=RUN_STEPS,
        reports_dir=str(reports_dir),
    )
    counts = {dict(labels)["severity"]: value for labels, value in _samples(collector, "dast_run_findings").items()}
    assert list(_samples(collector, "dast_run_reports_readable").values()) == [1.0]

    assert counts["High"] == 1.0
    assert counts["Medium"] == 1.0
    assert counts["inconclusive"] == 2.0, "the report with no suffix is inconclusive by its payload"
    assert counts["ungraded"] == 1.0
    assert counts["unknown"] == 1.0
    assert counts["unreadable"] == 1.0
    # Another run's reports live in the same program directory, and are not this run's findings.
    assert counts["Critical"] == 0.0
    assert counts["Low"] == 0.0


def test_a_report_tree_this_process_cannot_see_reports_no_findings_at_all(tmp_path):
    """Zeros for "the run stored none" and zeros for "the gateway is reading the wrong tree" is the reading
    that makes a misconfigured deployment look like a run that found nothing — the failure the spool's own
    readability series exists to prevent, on the surface alerts fire from."""
    runs_dir, elsewhere = tmp_path / "runtime" / "runs", tmp_path / "another-tree" / "reports"
    run_id = "c" * 32
    _write_run(runs_dir, run_id, updated_at="2026-08-16T10:00:00", phase="8")
    _publish_to_spool(runs_dir, run_id)
    (elsewhere / "perimeter").mkdir(parents=True)
    (elsewhere / "perimeter" / f"{run_id}_a-finding.json").write_text(
        json.dumps({"severity": {"label": "High"}}), encoding="utf-8"
    )

    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=PHASES,
        check_statuses=CHECK_STATUSES,
        steps=RUN_STEPS,
        reports_dir=str(elsewhere),
    )

    assert list(_samples(collector, "dast_run_reports_readable").values()) == [0.0]
    assert _samples(collector, "dast_run_findings") == {}, (
        "a tree this process is not reading must report nothing rather than a run that found nothing"
    )


def test_run_progress_describes_the_executing_run_not_the_furthest_advanced_one(tmp_path):
    """A run spends its first phases before it writes much state, while an older run's finished state
    sits in the same tree. Read by "furthest advanced", a scrape taken during that window reported the
    older run's phase and its verdict counts as the current run's."""
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    _write_run(
        runs_dir,
        "a" * 32,
        updated_at="2026-08-11T10:30:00",
        phase="6",
        steps=["runbook", "change_analysis"],
        statuses=["safe", "safe", "vuln"],
    )
    _write_run(runs_dir, "b" * 32, updated_at="2026-08-10T09:00:00", phase="2", steps=["runbook"], statuses=["vuln"])
    _publish_to_spool(runs_dir, "b" * 32)

    collector = _collector(runs_dir)

    # The freshest stamp in the tree, whichever run carries it: the alert it feeds asks when anything
    # last advanced, and has to answer while nothing is executing.
    progress = _samples(collector, "dast_run_last_progress_timestamp_seconds")
    assert list(progress.values())[0] == _epoch("2026-08-11T10:30:00")
    phases = _samples(collector, "dast_run_phase")
    assert [dict(labels)["phase"] for labels, value in phases.items() if value == 1.0] == ["2"]
    checks = {dict(labels)["status"]: value for labels, value in _samples(collector, "dast_run_checks").items()}
    assert checks == {"vuln": 1.0, "safe": 0.0, "inconclusive": 0.0, "not-tested": 0.0}
    steps = {dict(labels)["step"]: value for labels, value in _samples(collector, "dast_run_steps_done").items()}
    assert steps == {"runbook": 1.0, "change_analysis": 0.0, "audit": 0.0}


def test_a_tree_with_no_executing_run_reports_no_phase_and_no_verdicts(tmp_path):
    """Every run in the tree has ended, so there is no phase to be in. Reporting the last one's anyway
    is what makes a finished run look like a live one on a dashboard."""
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    _write_run(runs_dir, "c" * 32, updated_at="2026-08-11T10:30:00", phase="6", steps=["runbook"], statuses=["vuln"])

    collector = _collector(runs_dir)

    assert list(_samples(collector, "dast_run_last_progress_timestamp_seconds").values())[0] > 0
    assert [value for value in _samples(collector, "dast_run_phase").values() if value == 1.0] == []
    assert set(_samples(collector, "dast_run_checks").values()) == {0.0}
    assert set(_samples(collector, "dast_run_steps_done").values()) == {0.0}


def test_an_empty_run_tree_reports_zero_progress_rather_than_no_series(tmp_path):
    """`time() - <progress>` over an absent series produces no point, so the alert that should say
    "scans stopped" would stay silent exactly when nothing is running."""
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()

    progress = _samples(_collector(runs_dir), "dast_run_last_progress_timestamp_seconds")

    assert list(progress.values()) == [0.0]


def test_a_run_folder_is_listed_only_when_it_is_a_directory(tmp_path):
    """The metrics reader walks the whole tree, and a stray file beside the run folders is not a run."""
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    (runs_dir / "a-run").mkdir()
    (runs_dir / "notes.txt").write_text("", encoding="utf-8")

    assert run_folder.run_ids(str(runs_dir)) == ("a-run",)
    assert run_folder.run_ids(str(tmp_path / "absent")) == ()


def _probe(application, path):
    captured = {}

    def start_response(status, headers):
        captured["status"] = status

    body = b"".join(application({"PATH_INFO": path}, start_response))
    return captured["status"], body


def test_the_readiness_probe_answers_from_the_current_state_not_the_state_at_boot():
    """A worker that could serve at boot and cannot now must say so, which is the whole point of
    asking again per request."""
    ready = {"value": True}
    application = listener_mod.probe_app(is_ready=lambda: ready["value"])

    assert _probe(application, listener_mod.LIVENESS_PATH) == ("200 OK", b'{"status": "ok"}')
    assert _probe(application, listener_mod.READINESS_PATH) == ("200 OK", b'{"status": "ok"}')

    ready["value"] = False
    status, body = _probe(application, listener_mod.READINESS_PATH)
    assert status.startswith("503")
    assert json.loads(body) == {"status": "not ready"}


def test_the_listener_serves_metrics_and_probes_on_one_port(tmp_path):
    """The three paths are one listener, so the routing between them is what a scraper depends on:
    swap the condition and `/metrics` answers the probe app's 404 with every collector still correct."""
    registry = prometheus_registry.CollectorRegistry()
    prometheus_client.Gauge("dast_listener_probe", "A series this case registered.", registry=registry)
    server = listener_mod.start(host="127.0.0.1", port=0, is_ready=lambda: True, registry=registry)
    port = server.server_port
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{listener_mod.METRICS_PATH}") as response:
            body = response.read().decode()
        assert "dast_listener_probe" in body
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{listener_mod.LIVENESS_PATH}") as response:
            assert json.loads(response.read()) == {"status": "ok"}
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/anything-else")
        assert refused.value.code == 404
    finally:
        server.shutdown()


def test_a_label_value_that_has_not_occurred_is_present_at_zero(tmp_path, monkeypatch):
    """A counter with no child emits no sample, so a rate over a healthy deployment has nothing to
    divide and the alert cannot fire in either direction. Presence at zero is the whole point."""
    layout, org = _installation(tmp_path, monkeypatch, logging_block=_stream_block())
    observability.configure(service="dast-gateway", env={}, layout=layout, org=org)
    service, environment = logs_mod.identity()
    labels = {"service": service, "environment": environment, "outcome": "a-primed-outcome"}
    assert prometheus_registry.REGISTRY.get_sample_value("dast_runs_total", labels) is None

    metrics_mod.prime_labels(run_outcomes=["a-primed-outcome"])

    assert prometheus_registry.REGISTRY.get_sample_value("dast_runs_total", labels) == 0.0


def test_a_record_from_a_library_is_redacted_through_its_arguments(tmp_path, monkeypatch, capsys):
    """Every record a dependency emits takes this branch — the runner's own `%s` calls, werkzeug,
    gunicorn — and it is the only write-time credential strip they get."""
    layout, org = _installation(
        tmp_path,
        monkeypatch,
        logging_block=_stream_block(),
        creds=json.dumps({"account": {"password": SECRET}}),
    )
    observability.configure(service="dast-runner", env={}, layout=layout, org=org)

    logging.getLogger("a-library").warning("token %s for %s", SECRET, "tester")

    record = _emitted(capsys)[-1]
    assert SECRET not in json.dumps(record)
    # The substitution already happened, so no placeholder may survive into the rendered event either.
    assert "%s" not in record["event"]
    assert "tester" in record["event"]
    assert record["redaction"] == "applied"


def test_the_wrapper_puts_records_in_the_journal_under_the_service_name(tmp_path):
    """The journal is where every deployed process's records go, and the identifier is what finds
    them: `SysLogHandler` sends none of its own, so without it `journalctl -t <service>` matches
    nothing. Driven through `dast/bin/dast`, which is what every agent invocation runs.
    """
    # macOS limits AF_UNIX addresses to 104 bytes; pytest's per-case directory can exceed that before the
    # socket name is added. The short directory changes no logging behaviour under test.
    with tempfile.TemporaryDirectory(prefix="dast-journal-", dir="/tmp") as socket_dir:
        socket_path = Path(socket_dir) / "log-socket"
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind(str(socket_path))
        receiver.settimeout(20)
        config = json.loads(json.dumps(logs_mod.BUILTIN_CONFIG))
        config["handlers"]["journal"]["address"] = str(socket_path)
        org_path = tmp_path / "org.yaml"
        org_path.write_text(yaml.safe_dump({"logging": {"target": "journal", "config": config}}), encoding="utf-8")

        try:
            completed = subprocess.run(
                # A command that prints JSON and names no target: what is asserted is that the wrapper
                # left the command's own stdout alone, not what any target declares.
                [str(REPO_ROOT / "dast" / "bin" / "dast"), "schema", "check-plan"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
                env={
                    **os.environ,
                    "PATH": f"{Path(sys.executable).parent}:{os.environ.get('PATH', '')}",
                    "DAST_LOG_TARGET": "journal",
                    "DAST_ORG_CONFIG": str(org_path),
                },
            )
            assert completed.returncode == 0, completed.stderr
            # `SysLogHandler` terminates a datagram with a NUL, which journald strips and json does not.
            datagram = receiver.recv(65535).decode().rstrip("\x00")
        finally:
            receiver.close()

    assert completed.stdout.startswith("{"), "the command's own output was disturbed"
    identifier, _, payload = datagram.partition(": ")
    assert identifier.split("[")[0].endswith("dast-engine"), datagram
    record = json.loads(payload)
    assert record["event"] == "cli.command"
    assert record["service"] == "dast-engine"


def test_the_command_record_carries_what_it_ran_and_how_it_ended(tmp_path, monkeypatch, capsys):
    """The point of wrapping dispatch is this record: which command ran, whether it succeeded, and how
    long it took. A failing command must be recorded as failing rather than not at all — by either way a
    handler signals failure, exiting with a code or returning one."""
    layout, org = _installation(tmp_path, monkeypatch, logging_block=_stream_block())
    observability.configure(service="dast-engine", env={}, layout=layout, org=org)
    runtime = types.SimpleNamespace(layout=layout)

    dast_engine._dispatch(lambda args, rt: None, Namespace(cmd="targets"), runtime)
    with pytest.raises(SystemExit):
        dast_engine._dispatch(lambda args, rt: (_ for _ in ()).throw(SystemExit(2)), Namespace(cmd="audit"), runtime)
    # A returned code is the other way a handler refuses, and it carries the same weight: recorded as the
    # outcome, and raised so the caller's status says so.
    with pytest.raises(SystemExit) as refusal:
        dast_engine._dispatch(lambda args, rt: 2, Namespace(cmd="gate-degraded"), runtime)
    assert refusal.value.code == 2
    # Only an `int` is a code. `bool` is an `int` subclass, so a handler answering `True` would otherwise
    # exit 1 and `False` exit 0 — a status inverted from what it meant.
    dast_engine._dispatch(lambda args, rt: True, Namespace(cmd="triage"), runtime)
    # A subcommand that crashes is the case an operator most needs the record for, so it is recorded as
    # failing rather than not at all.
    with pytest.raises(RuntimeError):
        dast_engine._dispatch(
            lambda args, rt: (_ for _ in ()).throw(RuntimeError("boom")), Namespace(cmd="sync"), runtime
        )

    records = [record for record in _emitted(capsys) if record["event"] == "cli.command"]
    assert [(record["cmd"], record["exit_code"]) for record in records] == [
        ("targets", 0),
        ("audit", 2),
        ("gate-degraded", 2),
        ("triage", 0),
        ("sync", 1),
    ]
    assert all(record["duration_ms"] >= 0 for record in records)


def test_a_degraded_gate_reaches_the_metrics_from_the_command_that_records_it(tmp_path):
    """A run that skipped work it was asked for must not scrape as a clean run: the alert this feeds is
    what says the perimeter ran without its AWS-backed asset source."""
    runs_dir = tmp_path / "runs"
    run_id = "d" * 32
    (runs_dir / run_id).mkdir(parents=True)
    _arm_network_gate(runs_dir, run_id, mode="unattended")
    with open(run_folder.integration_context_file(str(runs_dir), run_id), "w", encoding="utf-8") as handle:
        json.dump({"contract_version": "2.0",
                   "autonomous_policy": {"aws_asset_source": {"on_unavailable": "skip-source"}}}, handle)
    _publish_to_spool(runs_dir, run_id)

    exit_code = run_state_mutations.cmd_gate_degraded(
        Namespace(run_id=run_id, gate="network:route53-asset-source-login", detail="no session for the profile"),
        runs_dir=str(runs_dir), project_root=str(tmp_path),
        database_path=str(tmp_path / "history.db"),
    )
    assert exit_code == 0

    state = plan_models.RunState.model_validate(
        json.loads(Path(run_folder.run_state_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    )
    assert [row.gate for row in state.degradations] == ["network:route53-asset-source-login"]
    # Taken from the scenario's declaration rather than from the caller, so the record cannot name a
    # policy the gate does not answer to.
    assert state.degradations[0].policy_path == "aws_asset_source.on_unavailable"
    assert state.degradations[0].answer == "skip-source"

    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=PHASES,
        check_statuses=CHECK_STATUSES,
        steps=RUN_STEPS,
        gates=scenarios_registry.gate_names(),
    )
    degraded = {dict(labels)["gate"]: value for labels, value in _samples(collector, "dast_run_gate_degraded").items()}
    assert degraded["network:route53-asset-source-login"] == 1.0
    assert degraded["source-driven:source-pin"] == 0.0


def test_a_gate_whose_policy_forbids_degrading_is_refused(tmp_path):
    """The policy is the operator's pre-authorisation. A run that degrades a gate answered `fail` would
    launder work it had no authority to skip into a warning."""
    runs_dir = tmp_path / "runs"
    run_id = "e" * 32
    (runs_dir / run_id).mkdir(parents=True)
    _arm_network_gate(runs_dir, run_id, mode="unattended")
    with open(run_folder.integration_context_file(str(runs_dir), run_id), "w", encoding="utf-8") as handle:
        json.dump({"contract_version": "2.0",
                   "autonomous_policy": {"aws_asset_source": {"on_unavailable": "fail"}}}, handle)

    exit_code = run_state_mutations.cmd_gate_degraded(
        Namespace(run_id=run_id, gate="network:route53-asset-source-login", detail=""),
        runs_dir=str(runs_dir), project_root=str(tmp_path), database_path=str(tmp_path / "history.db")
    )
    assert exit_code == 4
    assert not Path(run_folder.run_state_file(str(runs_dir), run_id)).exists()


def test_an_absent_answer_does_not_authorise_a_degrade(tmp_path):
    """Absence is not permission — the property every field outside `integrators.ASSUMABLE_FIELDS` rests on.
    Distinct from the contrary-answer refusal above: this one has nothing to compare against."""
    runs_dir = tmp_path / "runs"
    run_id = "f" * 32
    (runs_dir / run_id).mkdir(parents=True)
    _arm_network_gate(runs_dir, run_id, mode="unattended")
    with open(run_folder.integration_context_file(str(runs_dir), run_id), "w", encoding="utf-8") as handle:
        json.dump({"contract_version": "2.0",
                   "autonomous_policy": {"aws_session": {"on_unavailable": "fail"}}}, handle)

    exit_code = run_state_mutations.cmd_gate_degraded(
        Namespace(run_id=run_id, gate="network:route53-asset-source-login", detail=""),
        runs_dir=str(runs_dir), project_root=str(tmp_path), database_path=str(tmp_path / "history.db")
    )

    assert exit_code == 4
    assert not Path(run_folder.run_state_file(str(runs_dir), run_id)).exists()


def test_an_attended_run_records_a_degrade_with_no_registered_policy(tmp_path):
    """The attended run's gate is the operator's to settle in person, so it needs no policy to answer it.
    The run still carries a context file — the driver writes its session capacity there — so what decides
    is the launch mode and not whether that file exists."""
    runs_dir = tmp_path / "runs"
    run_id = "0" * 32
    (runs_dir / run_id).mkdir(parents=True)
    _arm_network_gate(runs_dir, run_id, mode="attended")
    with open(run_folder.integration_context_file(str(runs_dir), run_id), "w", encoding="utf-8") as handle:
        json.dump({"execution_policy": {"session_capacity": 1}}, handle)

    exit_code = run_state_mutations.cmd_gate_degraded(
        Namespace(run_id=run_id, gate="network:route53-asset-source-login", detail="no session"),
        runs_dir=str(runs_dir), project_root=str(tmp_path),
        database_path=str(tmp_path / "history.db"),
    )

    assert exit_code == 0
    state = plan_models.RunState.model_validate(
        json.loads(Path(run_folder.run_state_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    )
    assert [row.gate for row in state.degradations] == ["network:route53-asset-source-login"]
    # A person authorised this one, so the record may not name an integrator that does not exist.
    assert state.degradations[0].answer_source == "operator"


def test_a_degradation_survives_the_snapshot_that_initialises_the_run(tmp_path):
    """The gate is resolved in Phase 0 and `snapshot` writes this file in Phase 2. Re-initialising it
    plainly erased the record before either durable consumer — the metrics collector and the handed-back
    run record — ever read it."""
    runs_dir = tmp_path / "runs"
    run_id = "9" * 32
    (runs_dir / run_id).mkdir(parents=True)
    _arm_network_gate(runs_dir, run_id, mode="attended")
    run_state_mutations.cmd_gate_degraded(
        Namespace(run_id=run_id, gate="network:route53-asset-source-login", detail="no session"),
        runs_dir=str(runs_dir), project_root=str(tmp_path),
        database_path=str(tmp_path / "history.db"),
    )

    initialised = plan_state.initialise_run_state(str(runs_dir), run_id, target="perimeter")

    assert [row["gate"] for row in initialised["degradations"]] == ["network:route53-asset-source-login"]
    # Provenance survives the round trip too, or the record loses who authorised the skip.
    assert initialised["degradations"][0]["answer_source"] == "operator"
    assert initialised["phase"] == "2"


def test_a_degradation_recorded_before_provenance_existed_claims_no_authority(tmp_path):
    """A row from an older build carries no `answer_source`, and the model default is what a reader gets for
    it. Naming an authority there would credit the integrator with a skip it never answered — the same
    laundering the refusal prevents, in the record rather than the exit code."""
    runs_dir = tmp_path / "runs"
    run_id = "8" * 32
    (runs_dir / run_id).mkdir(parents=True)
    older_row = {
        "gate": "network:route53-asset-source-login",
        "policy_path": "aws_asset_source.on_unavailable",
        "answer": "skip-source",
        "detail": "no session",
        "recorded_at": "2026-08-13T18:00:00",
    }
    with open(run_folder.run_state_file(str(runs_dir), run_id), "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "run_id": run_id, "target_name": "perimeter", "degradations": [older_row]}, handle)

    initialised = plan_state.initialise_run_state(str(runs_dir), run_id, target="perimeter")

    # Read through the model, which is where the default applies: `to_dict` writes only the fields that were
    # set, so the carried-forward row has no `answer_source` key of its own.
    carried = plan_models.RunState.model_validate(initialised).degradations[0]
    assert carried.gate == "network:route53-asset-source-login"
    assert carried.answer_source == ""


def test_a_spool_the_scrape_cannot_read_says_so_instead_of_reading_as_quiet(tmp_path, monkeypatch):
    """Every phase, verdict and gate series is zero when no run is found — which is also what a healthy
    idle deployment looks like. Without its own series, a scrape that has lost sight of the spool is
    indistinguishable from one with nothing to report."""
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    _write_run(runs_dir, "1" * 32, updated_at="2026-08-12T10:30:00", phase="6", statuses=["vuln"])

    def _refuse(*_args, **_kwargs):
        raise spool.HostRunSpoolError("the runs root exists but cannot be listed: Permission denied")

    monkeypatch.setattr(metrics_mod.spool, "live_run_id", _refuse)
    collector = _collector(runs_dir)

    assert list(_samples(collector, "dast_run_spool_readable").values()) == [0.0]
    # The stamp still answers, because the alert it feeds asks whether anything is advancing at all.
    assert list(_samples(collector, "dast_run_last_progress_timestamp_seconds").values())[0] > 0
