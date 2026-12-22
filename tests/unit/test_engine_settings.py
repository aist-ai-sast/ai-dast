"""What a run costs when the engine resolves its settings from the wrong environment.

`settings.resolve_settings(env)` answers two questions from one environment: where this engine reads and
writes, and which organisation it is running for. Getting either from somewhere else is not an incorrect
string — it is a run whose evidence lands in a tree nobody reads, or a run pushed to an organisation's
durable repository that the caller did not choose.

The shape these cases exist for was found by running the suite, not by reading it: the engine is loaded
repeatedly under a different `DAST_*` environment each time — `tests/conftest.py` does it per test and the
containers do it per process — so anything resolved once and kept would be served to every later load.
`settings.EngineSettings` holds the full statement of why this is a value rather than module constants.

The exclusion list is deliberately not asserted here. Its consequence is the sync's refusal, and
`tests/integration/test_sync_restore_reset.py` already drives that refusal through the sync itself.
"""

import os
import sqlite3
from pathlib import Path

import pytest
from dastlib import org_config, settings as settings_mod

from tests.conftest import TEST_ORG_CONFIG

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_instance_config_is_used_without_inheriting_engine_or_ambient_config(tmp_path, monkeypatch):
    engine = tmp_path / "engine"
    instance = tmp_path / "instance"
    for root, engagement in ((engine, "engine-decoy"), (instance, "instance-report")):
        config = root / "dast" / "config"
        config.mkdir(parents=True)
        (config / "org.yaml").write_text(f"reporting:\n  engagement: {engagement}\n")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(engine / "dast" / "config" / "org.yaml"))
    settings = settings_mod.resolve_settings({
        "DAST_PROJ": str(engine), "DAST_INSTANCE_ROOT": str(instance),
    })
    assert settings.report_engagement == "instance-report"
    assert Path(settings.backup_exclude_file).is_relative_to(engine)

    empty_instance = tmp_path / "empty"
    empty = settings_mod.resolve_settings({
        "DAST_PROJ": str(engine), "DAST_INSTANCE_ROOT": str(empty_instance),
    })
    assert empty.org == {}


@pytest.mark.parametrize("body", ["checks: [unclosed\n", "- checks\n"], ids=["bad-yaml", "a-list"])
def test_a_service_refuses_to_start_on_an_organisation_file_it_cannot_use(tmp_path, body):
    """Read as empty, it would lift the organisation's check cap and nothing would say so."""
    config = tmp_path / "org.yaml"
    config.write_text(body)
    with pytest.raises(org_config.OrgConfigUnreadable, match="org.yaml"):
        org_config.require_org_config(str(tmp_path), {"DAST_ORG_CONFIG": str(config)})


def test_a_service_refuses_to_start_on_an_organisation_file_its_account_may_not_read(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    config = tmp_path / "org.yaml"
    config.write_text("checks: {max_per_run: 50}\n")
    config.chmod(0)
    with pytest.raises(org_config.OrgConfigUnreadable, match="Permission denied"):
        org_config.require_org_config(str(tmp_path), {"DAST_ORG_CONFIG": str(config)})


def _env(runtime_root: Path, **overrides):
    env = {
        "DAST_PROJ": str(REPO_ROOT),
        "DAST_HIST": str(runtime_root),
        "DAST_DB": str(runtime_root / "history.db"),
        "DAST_REPORTS": str(runtime_root / "reports"),
        # The suite's own organisation, pinned rather than left to fall through: a box that exports
        # `DAST_ORG_CONFIG` would otherwise make these cases read an operator's live configuration, and
        # the committed `dast/config/org.yaml` is the operating organisation's own.
        "DAST_ORG_CONFIG": str(TEST_ORG_CONFIG),
    }
    env.update(overrides)
    return env


def test_two_engines_resolved_from_two_environments_do_not_share_a_store(tmp_path: Path):
    """Each resolution answers from its own environment, so one run cannot write into another's store.

    Two runs configured against two runtime trees is what the suite and the two container stacks do. If a
    location were resolved once and kept, the second run would write its database, its run folders and its
    reports into the first's tree: two runs' evidence interleaved in one store, and each audit reading rows
    it did not produce.
    """
    first, second = tmp_path / "one", tmp_path / "two"
    first.mkdir()
    second.mkdir()

    a = settings_mod.resolve_settings(_env(first))
    b = settings_mod.resolve_settings(_env(second))

    # Write through each resolution and read back through it — the operation that pays for a shared store.
    for resolved in (a, b):
        Path(resolved.layout.runs_dir).mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(resolved.layout.database_path) as connection:
            connection.execute("CREATE TABLE marker (tree TEXT)")
            connection.execute("INSERT INTO marker VALUES (?)", (resolved.layout.history_dir,))

    for resolved in (a, b):
        with sqlite3.connect(resolved.layout.database_path) as connection:
            rows = connection.execute("SELECT tree FROM marker").fetchall()
        assert rows == [(resolved.layout.history_dir,)], (
            f"the store at {resolved.layout.database_path} holds another engine's rows: {rows}"
        )


def test_the_organisation_a_run_belongs_to_comes_from_the_environment_it_was_given(tmp_path: Path):
    """The whole resolution follows the caller's environment, the organisation file included.

    The organisation file supplies the durable-backup destination — where a run's findings and evidence
    leave the box for. `layout` and `org_config` each read their own `DAST_*` names, so an engine that
    threaded the caller's environment into one and not the other would resolve a caller's paths and the
    *box's* organisation: a run isolated from the live tree in every respect except the repository it
    pushes that tree to.
    """
    elsewhere = tmp_path / "another-org"
    (elsewhere / "config").mkdir(parents=True)
    org_file = elsewhere / "config" / "org.yaml"
    org_file.write_text("backup:\n  repo: rclone:another-org:dast\n", encoding="utf-8")

    ours = settings_mod.resolve_settings(_env(tmp_path / "ours"))
    theirs = settings_mod.resolve_settings(_env(tmp_path / "theirs", DAST_ORG_CONFIG=str(org_file)))

    assert theirs.backup_repo == "rclone:another-org:dast", (
        "the organisation file named in the caller's environment did not govern the resolution, so the "
        "run would push to whichever organisation the process happens to be configured for"
    )
    assert ours.backup_repo != theirs.backup_repo, "both resolutions read one organisation file"


def test_a_backup_destination_from_the_environment_beats_the_organisation_file(tmp_path: Path):
    """A per-run override reaches the resolution, which is how one run is sent to a different repository.

    The organisation file holds the defaults and the environment overrides them per run. Without that, a run
    the operator directed elsewhere would push to the default instead — a run's evidence written to a
    repository nobody chose for it. The transport pair matters for the same reason in the other direction:
    it is the pacing a shared cloud backend needs, and losing it turns a push into a rate-limit failure.

    The defaults are written here rather than read from the committed `dast/config/org.yaml`, because that
    file invites an organisation to leave `repo` empty and run without durable backup — so reading it would
    make this case fail on a configuration choice instead of on a defect.
    """
    org_file = tmp_path / "org.yaml"
    org_file.write_text(
        "backup:\n"
        "  repo: rclone:the-default:dast\n"
        "  password_file: /etc/dast/default-password\n"
        "  transport_args: serve restic --stdio --tpslimit 10\n"
        "  transport_timeout: 5m\n",
        encoding="utf-8",
    )
    base = _env(tmp_path / "runtime", DAST_ORG_CONFIG=str(org_file))

    default = settings_mod.resolve_settings(base)
    overridden = settings_mod.resolve_settings(
        {
            **base,
            "DAST_BACKUP_REPO": "rclone:other-destination:dast",
            "DAST_BACKUP_PASSWORD_FILE": str(tmp_path / "pw"),
            "DAST_BACKUP_TRANSPORT_ARGS": "serve restic --stdio --tpslimit 2",
            "DAST_BACKUP_TRANSPORT_TIMEOUT": "20m",
        }
    )

    assert (
        default.backup_repo,
        default.backup_password_file,
        default.backup_transport_args,
        default.backup_transport_timeout,
    ) == (
        "rclone:the-default:dast",
        "/etc/dast/default-password",
        "serve restic --stdio --tpslimit 10",
        "5m",
    ), "the organisation file did not supply the defaults a run pushes with"

    assert (
        overridden.backup_repo,
        overridden.backup_password_file,
        overridden.backup_transport_args,
        overridden.backup_transport_timeout,
    ) == (
        "rclone:other-destination:dast",
        str(tmp_path / "pw"),
        "serve restic --stdio --tpslimit 2",
        "20m",
    ), "a per-run override did not reach the resolution, so the run pushes with the wrong settings"


def test_an_organisation_that_configures_no_backup_resolves_to_no_destination(tmp_path: Path):
    """An empty `repo:` resolves to no destination, which is what the durability gate refuses on.

    `dast/config/org.yaml` states that leaving `repo` empty runs without durable backup. That has to reach
    the resolution as an empty string rather than as a missing key or a crash, because the sync's refusal
    reads it — an organisation with no backup configured must be told the push cannot run, not have the
    engine fail to start.
    """
    org_file = tmp_path / "org.yaml"
    org_file.write_text("backup:\n  repo: ''\n", encoding="utf-8")

    resolved = settings_mod.resolve_settings(_env(tmp_path / "runtime", DAST_ORG_CONFIG=str(org_file)))

    assert resolved.backup_repo == ""
    assert resolved.backup_password_file == ""
