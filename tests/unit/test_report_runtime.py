import dataclasses
import json
from argparse import Namespace

import pytest
from dastlib.cli import registry as cli_registry_mod
from dastlib.reporting import commands as report_commands_mod


class _FakeConnection:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class _FakeHistoryDatabase:
    def __init__(self, connection):
        self._connection = connection

    def connect(self):
        return self._connection


def test_spa_payload_escapes_script_delimiters_and_line_separators():
    payload = str(report_commands_mod._spa_payload({"value": "</script>\u2028next\u2029"}))

    assert "</script>" not in payload
    assert "\u2028" not in payload
    assert "\u2029" not in payload
    assert "\\u003c/script>" in payload
    assert "\\u2028" in payload
    assert "\\u2029" in payload


def test_cmd_relink_rebuilds_dashboard_hub_triage_and_sync(monkeypatch, isolated_dast, capsys):
    fake_connection = _FakeConnection()
    runtime = dataclasses.replace(
        isolated_dast.load_runtime(), open_connection=lambda: fake_connection)
    calls = []

    monkeypatch.setattr(cli_registry_mod, "_run_dashboard",
                        lambda args, _runtime: calls.append(("dashboard", args)))
    monkeypatch.setattr(
        report_commands_mod,
        "build_hub",
        lambda conn, **_kwargs: calls.append(("hub", conn)),
    )
    monkeypatch.setattr(
        cli_registry_mod,
        "_triage_board_write",
        lambda _runtime: (lambda conn: calls.append(("triage", conn)) or "/tmp/triage.html"),
    )
    monkeypatch.setattr(cli_registry_mod, "_run_sync", lambda args, _runtime: calls.append(("sync", args)))

    args = Namespace(cmd="relink")
    isolated_dast.load_command("relink", runtime)(args)
    out = capsys.readouterr().out

    assert calls == [
        ("dashboard", args),
        ("hub", fake_connection),
        ("triage", fake_connection),
        ("sync", args),
    ]
    assert fake_connection.closed is True
    assert "triage board -> /tmp/triage.html" in out


def test_a_sync_that_faults_leaves_relink_rather_than_being_reported_as_a_line(
        monkeypatch, isolated_dast, capsys):
    """A swallowed sync left the run reporting success with its evidence still on the box, and the closer's
    contract now states that a faulted sync exits non-zero. So the fault is named AND propagated."""
    runtime = dataclasses.replace(
        isolated_dast.load_runtime(), open_connection=lambda: _FakeConnection())
    monkeypatch.setattr(cli_registry_mod, "_run_dashboard", lambda args, _runtime: None)
    monkeypatch.setattr(report_commands_mod, "build_hub", lambda conn, **_kwargs: None)
    monkeypatch.setattr(
        cli_registry_mod, "_triage_board_write",
        lambda _runtime: (lambda _conn: "/tmp/triage.html"))

    def faulting_sync(_args, _runtime):
        raise RuntimeError("the repository went away mid-push")

    monkeypatch.setattr(cli_registry_mod, "_run_sync", faulting_sync)

    with pytest.raises(RuntimeError, match="went away mid-push"):
        isolated_dast.load_command("relink", runtime)(Namespace(cmd="relink"))

    assert "auto-sync (relink): the repository went away mid-push" in capsys.readouterr().out


def test_a_run_whose_production_standing_is_unreadable_skips_its_page_and_still_rebuilds_the_hub(
    monkeypatch, isolated_dast, capsys
):
    """One run's page is not the whole command, and the alternative is worse than skipping it.

    The page's prod panel is drawn from the run's production asset, read from the armed spec. Rendering
    without it would publish every confirmed finding as a production gap — a claim about the run, made
    from a file nobody could read. The hub, the board and the other runs' pages owe nothing to this one,
    so they are rebuilt and the skipped run is named.
    """
    from tests.unit.test_cli_exit_codes import ACME_RUN, _armed_acme

    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", "https://acme.example.test", "--item", "AUTHN: login handling",
        "--check-id", "AUTHN", "--status", "safe", "--reasoning", "the session rotates on login",
    )
    armed = isolated_dast.history_dir / "runs" / run_id / "snapshot" / "target-spec.armed.json"
    armed.write_text('{"name": "acme', encoding="utf-8")
    monkeypatch.setattr(cli_registry_mod, "_run_sync", lambda _args, _runtime: 0)

    capsys.readouterr()
    isolated_dast.load_command("publish")(Namespace(cmd="publish", run_id=run_id))
    printed = capsys.readouterr().out

    assert "run report: SKIPPED" in printed and "target-spec.armed.json" in printed, \
        f"the skipped page was not named, or not named with its reason: {printed!r}"
    assert not (isolated_dast.reports_dir / "_runs" / run_id / "index.html").is_file(), \
        "a page was published from a production standing the run could not read"
    assert (isolated_dast.reports_dir / "index.html").is_file(), \
        "one unreadable run's spec cost every other run its hub entry"


def test_publish_creates_the_run_bundle_and_relinks_the_indexes(monkeypatch, isolated_dast):
    """The public operation produces both artifacts its consumer needs.

    Durability is a separate component outcome and is replaced here only at the external repository
    boundary. Report rendering, the hub, dashboard and triage board run for real.
    """
    from tests.unit.test_cli_exit_codes import ACME_RUN, _armed_acme

    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", "https://acme.example.test", "--item", "AUTHN: login handling",
        "--check-id", "AUTHN", "--status", "safe", "--reasoning", "the session rotates on login",
    )
    monkeypatch.setattr(cli_registry_mod, "_run_sync", lambda _args, _runtime: 0)

    isolated_dast.load_command("publish")(Namespace(cmd="publish", run_id=run_id))

    run_root = isolated_dast.reports_dir / "_runs" / run_id
    assert (run_root / "index.html").is_file()
    assert json.loads((run_root / "run.json").read_text(encoding="utf-8"))["run_id"] == run_id
    assert (isolated_dast.reports_dir / "index.html").is_file()
    assert (isolated_dast.reports_dir / "triage.html").is_file()
