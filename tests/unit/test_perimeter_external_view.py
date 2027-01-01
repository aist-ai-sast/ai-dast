import dataclasses
import json
import sqlite3
from argparse import Namespace

from dastlib.registry import targets as targets_mod
from dastlib.scenarios.network import (
    commands as network_commands,
    discovery_tools as discovery_tools_mod,
    models as models_mod,
    selection as selection_mod,
)


def test_external_view_records_a_failed_lookup_instead_of_reading_it_as_no_exposure(
    monkeypatch, isolated_dast, tmp_path
):
    """A53: the external view is what a perimeter run gets scoped on, so what it omits goes untested.

    Two things it must not conflate. An address whose InternetDB lookup FAILED carries no
    evidence either way — dropping it from the record makes "we could not look" read as "nothing
    is exposed", and the address leaves the run silently. And a name that resolves only to
    private space is a deliberate exclusion, which is only auditable if the name is still in the
    file that says why. So every input name appears under `resolved`, every public address under
    `observed_ports`, and a name that leaves the scope without a public address is counted where
    the reason belongs — `lookup-failed` when an address answered nothing, `unresolved` when
    resolution returned nothing at all — rather than falling out of the record entirely.

    The artifact path is asserted rather than supplied, because `--out` is optional and the
    default is composed from the `workspace` the facade injects: a delegation that binds the
    wrong value writes the run's recon artifacts somewhere the rest of the pipeline does not
    read, and every other assertion here would still pass.
    """
    runtime = isolated_dast.load_runtime()
    # No external CLI tool resolves, so the unit test cannot invoke the operator's configured AWS client.
    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: None)
    received_org = []
    monkeypatch.setattr(network_commands.assets_mod, "perimeter_config", lambda org: received_org.append(org) or {})

    # Globally routable literals, deliberately: `address_kind` reads the documentation ranges
    # (203.0.113.0/24, 198.51.100.0/24) as private, so a fixture built from those resolves every
    # name to internal-only and never reaches the lookup this case is about.
    public = {"edge.example.com": "45.60.71.10", "dark.example.com": "45.60.71.20"}
    private = {"intranet.example.com": ["10.0.0.5"]}
    monkeypatch.setattr(
        network_commands.internet_view_mod,
        "resolve_public",
        # `gone.example.com` resolves to nothing at all — the third way a name can leave the scope.
        lambda name: ([], [public[name]] if name in public else private.get(name, [])),
    )
    # The second address is the one whose lookup fails: InternetDB answered nothing about it.
    monkeypatch.setattr(
        network_commands.internet_view_mod,
        "observed_ports",
        lambda ip: {"ports": [443], "hostnames": [], "cpes": [], "vulns": []} if ip == "45.60.71.10" else None,
    )

    names_file = tmp_path / "candidates.txt"
    names_file.write_text(
        "edge.example.com\ndark.example.com\nintranet.example.com\ngone.example.com\n", encoding="utf-8"
    )

    assert (
        isolated_dast.load_command("perimeter-external-view")(
            Namespace(names_file=[str(names_file)], workers=2, out=None)
        )
        == 0
    )

    out_path = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon" / "external-view.json"
    view = json.loads(out_path.read_text(encoding="utf-8"))
    assert set(view["resolved"]) == {"edge.example.com", "dark.example.com", "intranet.example.com", "gone.example.com"}
    assert set(view["observed_ports"]) == {"45.60.71.10", "45.60.71.20"}
    assert view["observed_ports"]["45.60.71.20"] is None
    assert view["internal_only"] == ["intranet.example.com"]
    assert view["excluded"]["lookup-failed"] == 1
    assert view["excluded"]["unresolved"] == 1
    # The contract sends an agent to `dast perimeter-view --schema` instead of this module's source, so the
    # record written here has to be the shape that schema states — the writer serialises through the model,
    # and this is what keeps a field added on one side from being absent on the other.
    endpoint = view["endpoints"][0]
    assert set(endpoint) == set(models_mod.PerimeterEndpoint.model_fields)
    assert all(isinstance(port, int) for port in endpoint["ports"] + endpoint["non_web_ports"])

    assert received_org == [runtime.settings.org], "the facade must pass the organisation config it resolved"

    scoped = {endpoint["name"]: endpoint for endpoint in view["endpoints"]}
    assert list(scoped) == ["edge.example.com"]
    assert scoped["edge.example.com"]["ports"] == [443]


class _SpecDouble:
    """Only what `cmd_perimeter_select` asks a spec for."""

    def __init__(self, skills, exclude=()):
        self._skills = skills
        self.exclude = list(exclude)

    def network_check_skills(self):
        return list(self._skills)

    def network_scope_setting(self, key, default=None):
        return default


def test_select_writes_the_run_s_scope_where_the_rest_of_the_pipeline_reads_it(monkeypatch, isolated_dast):
    """`perimeter-select` decides which slice of the perimeter a run tests, and three values reach
    it only through the facade's delegation — the workspace, the spec loader and the database
    handle. A wrong binding on any of them is silent: the command writes a scope somewhere nobody
    reads, or ranks against an empty history and picks the wrong hosts. So this asserts the
    slice's own artifacts at their default locations, and one asset row in the database the
    handle opened.
    """
    isolated_dast.run("init")
    runtime = dataclasses.replace(isolated_dast.load_runtime(), load_spec=lambda name: _SpecDouble(["tls"]))

    recon_dir = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "external-view.json").write_text(
        json.dumps(
            {
                "endpoints": [
                    {
                        "name": "edge.example.com",
                        "ips": ["45.60.71.10"],
                        "ports": [443],
                        "non_web_ports": [],
                        "vulns": [],
                        "cpes": [],
                        "role": "edge.example.com",
                        "score": 9,
                        "aliases": [],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (recon_dir / "sources.json").write_text(
        json.dumps(
            {
                "sources": [{"source": "subfinder", "status": "skipped", "detail": "not installed"}],
                "skipped": ["subfinder"],
            }
        ),
        encoding="utf-8",
    )

    assert (
        isolated_dast.load_command("perimeter-select", runtime)(
            Namespace(target="perimeter", external_view=None, out=None, limit=None)
        )
        == 0
    )

    assert json.loads((recon_dir / "assets-scoped.json").read_text(encoding="utf-8"))["all"] == ["edge.example.com"]
    assert (recon_dir / "assets-scoped.txt").read_text(encoding="utf-8") == "edge.example.com\n"
    ledger = json.loads((recon_dir / "coverage-ledger.json").read_text(encoding="utf-8"))
    assert ledger["pool"] == 1
    # The ledger says why each endpoint was picked; beside a pool that quietly lost a source it would
    # be describing coverage the run never had, so what the pool was built from travels with the slice.
    assert ledger["discovery_sources_skipped"] == ["subfinder"]
    assert isolated_dast.db_rows("SELECT target, asset, exposure FROM perimeter_assets") == [
        ("perimeter", "edge.example.com", "443")
    ]


def test_select_never_spends_a_slot_on_a_host_the_target_excludes(isolated_dast):
    """An excluded host is never tested, so it is never covered: ranked with the rest it would head every slice
    and take the slot. The selection reads the exclusions from the target's own spec and leaves the host out
    of the slice, the scoped list and the ledger's selection, recording why."""
    isolated_dast.run("init")
    runtime = dataclasses.replace(
        isolated_dast.load_runtime(), load_spec=lambda name: _SpecDouble(["tls"], exclude=["*.partner.example"]))
    recon_dir = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)

    def endpoint(name, score):
        return {"name": name, "ips": ["45.60.71.10"], "ports": [443], "non_web_ports": [], "vulns": [], "cpes": [],
                "role": name, "score": score, "aliases": []}

    # The excluded host scores highest, so without the exclusion it is the one the single slot goes to.
    (recon_dir / "external-view.json").write_text(json.dumps({"endpoints": [
        endpoint("cdn.partner.example", 99), endpoint("app.example.com", 1)]}), encoding="utf-8")

    assert isolated_dast.load_command("perimeter-select", runtime)(
        Namespace(target="perimeter", external_view=None, out=None, limit=1)) == 0

    assert json.loads((recon_dir / "assets-scoped.json").read_text(encoding="utf-8"))["all"] == ["app.example.com"]
    ledger = json.loads((recon_dir / "coverage-ledger.json").read_text(encoding="utf-8"))
    assert [row["name"] for row in ledger["selected"]] == ["app.example.com"]
    assert ledger["excluded_by_target"] == [{"name": "cdn.partner.example", "excluded_by": "*.partner.example"}]


def test_reachable_exits_2_when_the_external_service_cannot_answer(monkeypatch, isolated_dast):
    """`perimeter-reachable`'s exit code IS its verdict, so a caller gates on it — and the one
    outcome a caller must never read as "closed" is the service failing us. 2 means undetermined.
    """
    monkeypatch.setattr(
        network_commands,
        "_checkhost_tcp",
        lambda host, port, nodes, timeout, poll_interval: (None, {"error": "service unavailable"}),
    )

    try:
        isolated_dast.load_command("perimeter-reachable")(
            Namespace(host="edge.example.com", port=443, control_port=1, nodes=4, timeout=5, poll_interval=1)
        )
    except SystemExit as exit_code:
        assert exit_code.code == 2
    else:
        raise AssertionError("an undetermined measurement must not return a verdict")


def _fixed_host_spec_file(targets_dir, name, integration_block, *, prod_host=""):
    spec_dir = targets_dir / name
    spec_dir.mkdir(parents=True)
    # One asset, `app`, addressed on test and (when given) on prod.
    prod = f'  prod: {{rules: controlled-write, addresses: {{app: "{prod_host}"}}}}\n' if prod_host else ""
    (spec_dir / "target.yaml").write_text(
        f"name: {name}\n"
        "environments:\n"
        "  default_tier: test\n"
        f'  test: {{rules: full, addresses: {{app: "https://{name}.example.com"}}}}\n'
        f"{prod}"
        "assets:\n"
        "  - id: app\n"
        "    required_checks:\n"
        "      - {id: AUTHN, skill: auth, scope: \"login/session handling\"}\n"
        f"integration: {integration_block}\n",
        encoding="utf-8",
    )


def test_select_leaves_an_endpoint_its_own_target_tests_to_that_target(isolated_dast):
    """One perimeter run covers a slice of an estate far larger than it, so a slot spent on a host another
    target already covers in its own runs leaves unseen surface unseen. The exclusion reads the other spec's
    own integration: an autonomous target claims EVERY host it declares — across all its tiers, because its
    source-driven flow tests the inventory tier and cross-validates its production tier — while one with no
    integration claims nothing. The claimed endpoints stay in the measured pool and leave only the slice —
    named in the ledger with their owner, so nobody reads them later as surface this programme never found.
    """
    isolated_dast.run("init")
    targets_dir = isolated_dast.root / "specs"
    # Its own runs are dispatched at the `test` tier and nowhere else, which its inventory is what says.
    _fixed_host_spec_file(
        targets_dir,
        "runs-on-its-own",
        "{enabled: true, scenarios: [autonomous], autonomous: {enabled: true, "
        "inventory: {source: static, stands: [{id: test, labels: {autonomous: approved}, "
        f"source_commits: {{app: {'a' * 40}}}}}]}}}}}}",
        prod_host="https://prod.example.com",
    )
    _fixed_host_spec_file(targets_dir, "tested-by-nobody", "{}")

    runtime = isolated_dast.load_runtime()
    runtime = dataclasses.replace(
        runtime,
        load_spec=lambda name: _SpecDouble(["tls"]),
        settings=dataclasses.replace(
            runtime.settings,
            layout=dataclasses.replace(runtime.settings.layout, target_specs_dir=str(targets_dir)),
        ),
    )

    recon_dir = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "external-view.json").write_text(
        json.dumps(
            {
                "endpoints": [
                    {
                        "name": name,
                        "ips": ["45.60.71.10"],
                        "ports": [443],
                        "non_web_ports": [],
                        "vulns": [],
                        "cpes": [],
                        "role": name,
                        "score": 9,
                        "aliases": [],
                    }
                    for name in ("runs-on-its-own.example.com", "tested-by-nobody.example.com", "prod.example.com")
                ]
            }
        ),
        encoding="utf-8",
    )

    assert (
        isolated_dast.load_command("perimeter-select", runtime)(
            Namespace(target="perimeter", external_view=None, out=None, limit=None)
        )
        == 0
    )

    # The production host is claimed too: its owner cross-validates that tier during the same source-driven
    # flow, so it is that target's surface, not the perimeter's. Only the host no target declares stays a
    # candidate. Both the owner's tiers (test + prod) leave the slice, named with their owner in the ledger.
    assert json.loads((recon_dir / "assets-scoped.json").read_text(encoding="utf-8"))["all"] == [
        "tested-by-nobody.example.com"
    ]
    ledger = json.loads((recon_dir / "coverage-ledger.json").read_text(encoding="utf-8"))
    assert ledger["covered_by_other_targets"] == [
        {"name": "runs-on-its-own.example.com", "covered_by": "runs-on-its-own"},
        {"name": "prod.example.com", "covered_by": "runs-on-its-own"},
    ]
    # The measured estate keeps all three; only what remained to rank shrank.
    assert (ledger["pool"], ledger["candidates"]) == (3, 1)
    assert [row["name"] for row in ledger["deferred"]] == []
    # The pool the run measured keeps both, so the asset ledger the next run reads back does not churn.
    assert sorted(row[1] for row in isolated_dast.db_rows("SELECT target, asset FROM perimeter_assets")) == [
        "prod.example.com",
        "runs-on-its-own.example.com",
        "tested-by-nobody.example.com",
    ]


def test_a_host_two_targets_declare_is_attributed_to_the_first_owner_by_name(isolated_dast):
    """When two autonomous targets declare the same host, the ledger owner is the first target by name."""
    isolated_dast.run("init")
    targets_dir = isolated_dast.root / "specs"
    integration = (
        "{enabled: true, scenarios: [autonomous], autonomous: {enabled: true, "
        "inventory: {source: static, stands: [{id: test, labels: {autonomous: approved}, "
        f"source_commits: {{app: {'a' * 40}}}}}]}}}}}}"
    )
    _fixed_host_spec_file(targets_dir, "aaa-owner", integration, prod_host="https://shared.example.com")
    _fixed_host_spec_file(targets_dir, "zzz-owner", integration, prod_host="https://shared.example.com")

    claimed = targets_mod.hosts_claimed_by_autonomous_targets(str(targets_dir), exclude="perimeter")

    assert claimed["https://shared.example.com"] == "aaa-owner"


def test_only_a_host_s_own_floor_moves_it_through_the_rotation(isolated_dast):
    """A question an agent raised about a host the run never took up leaves its floor owed, and a re-test neither
    renews nor deepens what the floor covered."""
    isolated_dast.run("init")
    connection = sqlite3.connect(isolated_dast.db_path)
    for run, day in (("first", "2026-10-01"), ("second", "2026-12-01")):
        connection.execute("INSERT INTO runs(run_id, target, run_date) VALUES (?,?,?)", (run, "perimeter", day))
    for run, section, check, asset in (
            ("first", "floor", "NET-app-tls", "app.example.com"), ("second", "retest", "RETEST-1", "app.example.com"),
            ("second", "", "agent-1", "cdn.example.com")):
        connection.execute("INSERT INTO check_results(verdict_id, run_id, target, item, check_id, asset) "
                           "VALUES (?,?,?,?,?,?)", (check, run, asset, check, check, asset))
        if section:
            connection.execute("INSERT INTO plan_rows(run_id, section, row_id) VALUES (?,?,?)", (run, section, check))

    coverage = selection_mod.PerimeterAssetRepository(connection, "perimeter").coverage(["tls"])

    assert set(coverage) == {"app.example.com"}
    assert (coverage["app.example.com"].last_covered, coverage["app.example.com"].depth) == ("2026-10-01", "floor")
