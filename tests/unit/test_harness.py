"""Two product facts, and the one guard that keeps a test run off the operator's live tree.

What this file does NOT hold any more: cases whose subject was the suite's own helpers — that
`pin_engine_env` rejects a mistyped suffix, that `assert_engine_env_pinned` fails as well as passes,
that the suffix set is derived rather than restated, that a spawned process is armed for coverage.
Each protected the harness rather than the product, which `CR6` names as a shape not written here, and
together they cost a parse of every module under `dast/engine/` per session.

The isolation case below stays, and is the exception `CR6`'s shape rule yields to: what it asserts is
that the engine, asked by a test, resolves its store inside that test's own workspace. Reverted, the
suite runs `reindex` — which issues `DELETE FROM` against the projection tables — and `set-finding`
against the operator's real runtime tree, on any box that exports a `DAST_*` location.
"""

from pathlib import Path

from dastlib.layout import resolve_project_layout

from tests.conftest import TEST_ORG_CONFIG

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_init_creates_isolated_database(isolated_dast):
    result = isolated_dast.run("init")

    assert "initialised" in result.stdout
    assert isolated_dast.db_path.exists()
    assert isolated_dast.db_rows("SELECT name FROM sqlite_master WHERE type='table' AND name='runs'")


def test_fixture_isolation_survives_an_engine_variable_exported_on_the_box(isolated_dast):
    """Every test env is `os.environ.copy()` plus the fixture's pins, so anything the engine reads and
    the fixture does not pin is inherited from the box. An inherited `DAST_HIST`/`DAST_DB`/`DAST_REPORTS`
    points the engine at the operator's live runtime tree, where `reindex` issues `DELETE FROM` against
    the projection tables, `triage import` writes the live triage table and `set-finding` writes into the
    live report directory.

    The assertion is on **resolution**, not on the env dict: `resolve_project_layout` is the function the
    engine itself calls, so this fails for a value the fixture never set as well as for one it set under a
    name nothing reads.
    """
    layout = resolve_project_layout(isolated_dast.env)

    for label, resolved in (
        ("history_dir", layout.history_dir),
        ("database_path", layout.database_path),
        ("reports_dir", layout.reports_dir),
        ("operator_workspace_dir", layout.operator_workspace_dir),
    ):
        assert Path(resolved).is_relative_to(isolated_dast.root), (
            f"{label} resolves to {resolved}, outside the per-test workspace {isolated_dast.root}"
        )

    # `PROJ` is the deliberate exception and is pinned rather than merely excluded: it points at the real
    # repository, because the engine reads target specs, report templates and org.yaml from there. A change
    # that made it per-test would break every test that reads a target spec.
    assert isolated_dast.env["DAST_PROJ"] == str(REPO_ROOT)
    assert not Path(REPO_ROOT).is_relative_to(isolated_dast.root)

    # Test subprocesses use the suite's isolated organization configuration, not the operator's services.
    assert isolated_dast.env["DAST_ORG_CONFIG"] == str(TEST_ORG_CONFIG)
    assert not Path(TEST_ORG_CONFIG).is_relative_to(REPO_ROOT / "dast" / "config")
    assert isolated_dast.env["DAST_REQUIRE_DURABLE"] == "1"


def test_max_concurrent_runs_is_read_from_the_environment(isolated_dast):
    """The cap bounds how many autonomous runs the gateway admits against live targets. Its environment
    read is a continuation line of a multi-line statement, so `coverage.py` attributes it to the unchanged
    first line and no diff-coverage figure will ever mention it — this is the only thing that will.

    The clamp and the `ValueError` branch are asserted too: both exist so a bad value degrades to one run
    rather than to zero runs or a crash at import.
    """
    isolated_dast.env["DAST_MAX_CONCURRENT_RUNS"] = "4"
    assert isolated_dast.load_runtime().max_concurrent_runs == 4

    isolated_dast.env["DAST_MAX_CONCURRENT_RUNS"] = "0"
    assert isolated_dast.load_runtime().max_concurrent_runs == 1

    isolated_dast.env["DAST_MAX_CONCURRENT_RUNS"] = "not-a-number"
    assert isolated_dast.load_runtime().max_concurrent_runs == 1


def test_the_suite_reads_no_credential_store_of_the_operators(isolated_dast, monkeypatch):
    """A redactor is built from the organisation's `creds_path`, so the store that file names is opened
    by every command a test spawns. This suite points at an intentionally absent file and checks
    that the redactor reports its absence without opening an installation's store.
    """
    from dastlib import secret_scrub

    # `credential_store_path` resolves the organisation from the ambient environment, which is what a
    # spawned command carries and an in-process call does not — so the fixture's pin is applied here
    # too, and what this measures is the resolution every command the suite starts performs.
    monkeypatch.setenv("DAST_ORG_CONFIG", isolated_dast.env["DAST_ORG_CONFIG"])

    store = secret_scrub.credential_store_path(isolated_dast.env["DAST_PROJ"])

    # The product's own verdict, not a reading of the fixture's text: `secrets_for_project` answers a
    # tuple once it has loaded a store and None when it could not. Point `creds_path` at a store that
    # is there and this reddens — which is the way the operator's live secrets reach a test run.
    assert secret_scrub.secrets_for_project(isolated_dast.env["DAST_PROJ"]) is None, (
        f"the suite's organisation names a credentials store that loaded: {store}"
    )
