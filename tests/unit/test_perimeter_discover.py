import json
import os
from argparse import Namespace

import pytest
from dastlib import scenario_services
from dastlib.scenarios.network import (
    commands as network_commands,
    discovery_confluence as discovery_confluence_mod,
    discovery_tools as discovery_tools_mod,
)
from dastlib.workflow import gates as workflow_gates


class _FakeCompletedProcess:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_perimeter_discover_degrades_gracefully_with_no_tools_installed(monkeypatch, isolated_dast):
    """E6: every collection source is optional — with no CLI tools installed and no route53
    profile/cluster endpoints configured, discovery must still produce an assets.txt from
    whatever it *did* get (here: the mechanically fetched Confluence page), never crash."""
    monkeypatch.setattr(
        network_commands.assets_mod,
        "perimeter_config",
        lambda org: {
            "confluence_pages": [
                {
                    "id": "123",
                    "name": "owned",
                    "extraction": {
                        "type": "table-columns",
                        "headers": ["Domain"],
                    },
                },
                {
                    "id": "456",
                    "name": "temporarily-unavailable",
                    "extraction": {
                        "type": "table-columns",
                        "headers": ["Domain"],
                    },
                },
            ],
        },
    )
    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: None)

    class FakeConfluence:
        def confluence_page(self, page_id):
            if page_id == "456":
                raise discovery_confluence_mod.atlassian_mod.AtlassianError("page unavailable")
            assert page_id == "123"
            return {
                "version": {"number": 7},
                "body": {
                    "storage": {
                        "value": (
                            "<table><tr><th>Domain</th><th>Comment</th></tr>"
                            "<tr><td>owned-example.com</td><td>ignore.example.net</td></tr>"
                            "<tr><td>https://other-owned.example.org/path</td><td>-</td></tr></table>"
                        )
                    }
                },
            }

    monkeypatch.setattr(
        discovery_confluence_mod.atlassian_mod,
        "client_from_org",
        lambda org, service: FakeConfluence(),
    )

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace())

    assert os.path.exists(out_path)
    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assets = json.loads(fh.read())
    assert "owned-example.com" in assets["domains"]
    assert "other-owned.example.org" in assets["domains"]
    assert "ignore.example.net" not in assets["domains"]

    # What the pool was built from travels with it. A discovery that lost subdomain enumeration and
    # resolution assembles a different pool, not a smaller one — announced only on stdout, the run
    # then presents that pool as the pool, and the coverage ledger records a surface nobody saw.
    with open(os.path.join(os.path.dirname(out_path), network_commands.SOURCES_FILENAME), encoding="utf-8") as fh:
        record = json.loads(fh.read())
    assert set(record["skipped"]) >= {"subfinder", "dnsx", "route53", "confluence-page-456"}
    # The reason travels with the name wherever the gap is described. A stored record and the two lines
    # a reader sees are one rendering, so a slice cut from a reduced pool says what reduced it.
    assert "confluence-page-456 (page unavailable)" in network_commands.skipped_reasons_of(record)
    assert {entry["source"] for entry in record["sources"] if entry["status"] == "used"} == {"confluence-page-123"}
    unavailable = next(entry for entry in record["sources"] if entry["source"] == "confluence-page-456")
    assert "page unavailable" in unavailable["detail"]
    assert "confluence-page-456" in record["skipped"]

    confluence_source = isolated_dast.read_json(
        isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon" / "confluence-source.json"
    )
    assert confluence_source["status"] == "partial"
    assert [(page["id"], page["status"]) for page in confluence_source["pages"]] == [
        ("123", "complete"),
        ("456", "failed"),
    ]


def test_perimeter_discover_writes_where_the_pipeline_reads_and_uses_the_org_it_was_given(monkeypatch, isolated_dast):
    """The two values `perimeter-discover` receives from the facade, pinned by their consequence.

    `workspace` composes the recon directory the whole pipeline runs through —
    `external-view` reads what this writes and `plan-build --assets-file` reads the end of
    that chain — so a wrong binding disconnects the pipeline while every "the returned path
    exists" assertion stays green. `org` is where the operator's own seed domains come from,
    so a wrong binding empties the config silently. Neither is pinned by the other cases
    here, which stub the config and read back through the path the command returned.
    """
    org_yaml = isolated_dast.root / "org.yaml"
    org_yaml.write_text("perimeter:\n  static_domains: [seed.example.com]\n", encoding="utf-8")
    isolated_dast.env["DAST_ORG_CONFIG"] = str(org_yaml)

    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: None)

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace(confluence_domains_file=""))

    recon_dir = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon"
    assert out_path == str(recon_dir / "assets.txt")
    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assert "seed.example.com" in json.loads(fh.read())["domains"]


def test_perimeter_discover_collects_route53_and_cluster_endpoints(monkeypatch, isolated_dast):
    """When route53_profile + cluster_endpoints are configured and the tools ARE present,
    discover should fold their output into the final asset list."""
    monkeypatch.setattr(
        network_commands.assets_mod,
        "perimeter_config",
        lambda org: {"route53_profile": "probe-test", "cluster_endpoints": ["https://discovery.example/nodes"]},
    )
    monkeypatch.setattr(
        discovery_tools_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("aws", "curl") else None,
    )

    def fake_run(cmd, **kwargs):
        if cmd[0] == "aws":
            # The CLI applies the `--query` projection, so it answers with the zone names alone.
            assert cmd[cmd.index("--query") + 1] == "HostedZones[].Name"
            return _FakeCompletedProcess(stdout=json.dumps(["route53-owned.example.com."]))
        if cmd[0] == "curl":
            return _FakeCompletedProcess(stdout=json.dumps({"nodes": ["10.1.2.3", "cluster-node.example.net"]}))
        raise AssertionError(f"unexpected external tool invocation: {cmd}")

    monkeypatch.setattr(discovery_tools_mod.subprocess, "run", fake_run)

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace(confluence_domains_file=""))

    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assets = json.loads(fh.read())
    assert "route53-owned.example.com" in assets["domains"]
    assert "cluster-node.example.net" in assets["domains"]
    assert "10.1.2.3" in assets["ips"]


def test_workflow_discovery_requests_the_declared_route53_gate_instead_of_hiding_the_loss(monkeypatch, isolated_dast):
    monkeypatch.setattr(
        network_commands.assets_mod,
        "perimeter_config",
        lambda org: {"route53_profile": "probe-test"},
    )
    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        discovery_tools_mod.subprocess,
        "run",
        lambda cmd, **kwargs: _FakeCompletedProcess(returncode=1, stderr="session expired"),
    )
    context = Namespace(
        operator_workspace_dir=isolated_dast.env["DAST_OPERATOR_WORKSPACE"],
        org={},
        run_id="2026-08-24_network_deep_gate",
        runs_dir=str(isolated_dast.root / "runs"),
        runtime_services=scenario_services.build,
    )

    with pytest.raises(workflow_gates.GateRequest, match="route53-asset-source-login"):
        network_commands.cmd_perimeter_discover(Namespace(), context)


def test_perimeter_discover_skips_unreachable_cluster_endpoint(monkeypatch, isolated_dast):
    monkeypatch.setattr(
        network_commands.assets_mod,
        "perimeter_config",
        lambda org: {"cluster_endpoints": ["https://unreachable.example/nodes"]},
    )
    monkeypatch.setattr(
        discovery_tools_mod.shutil,
        "which",
        lambda name: "/usr/bin/curl" if name == "curl" else None,
    )
    monkeypatch.setattr(
        discovery_tools_mod.subprocess,
        "run",
        lambda cmd, **kwargs: _FakeCompletedProcess(returncode=7, stderr="connect failed"),
    )

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace(confluence_domains_file=""))

    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assets = json.loads(fh.read())
    assert assets["all"] == []


def test_perimeter_view_answers_for_one_endpoint_by_name_or_alias(isolated_dast, capsys):
    """A run classifies an endpoint's exposure from this record — is it ours, is the port the provider's,
    which non-web services are open.

    The file holds the whole estate, so reading it for one host loads every other endpoint too; and the
    field names it carries are stated nowhere an agent reads, which is why one greps the file or opens the
    engine's own source to learn what `cloudfront_alias` or `score` mean.
    """
    workspace = isolated_dast.env["DAST_OPERATOR_WORKSPACE"]
    os.makedirs(network_commands.assets_mod.recon_dir(workspace), exist_ok=True)
    with open(network_commands.assets_mod.external_view_file(workspace), "w") as handle:
        json.dump(
            {
                "endpoints": [
                    {
                        "name": "front.example.com",
                        "aliases": ["cameras.example.com"],
                        "cloudfront_alias": True,
                        "non_web_ports": [1701],
                        "score": 89,
                    },
                    {"name": "other.example.com", "aliases": [], "score": 12},
                ]
            },
            handle,
        )
    context = Namespace(operator_workspace_dir=workspace)

    network_commands.cmd_perimeter_view(Namespace(host="cameras.example.com"), context)
    by_alias = json.loads(capsys.readouterr().out)
    refusal = network_commands.cmd_perimeter_view(Namespace(host="absent.example.com"), context)

    assert by_alias["name"] == "front.example.com"
    assert by_alias["cloudfront_alias"] is True and by_alias["non_web_ports"] == [1701]
    assert "other.example.com" not in json.dumps(by_alias)
    assert refusal == 3


def test_perimeter_view_refuses_an_ambiguous_name_and_an_unbuilt_view(isolated_dast, capsys):
    """Two answers a caller must be able to tell apart from a real classification: a name that is one
    endpoint's own and another's alias, and a run that built no view at all — the explicit-scope branch skips
    discovery, so reading its absence as "not externally reachable" would be a claim nothing measured.
    """
    workspace = isolated_dast.env["DAST_OPERATOR_WORKSPACE"]
    context = Namespace(operator_workspace_dir=workspace)

    unbuilt = network_commands.cmd_perimeter_view(Namespace(host="front.example.com", schema=False), context)
    unbuilt_message = capsys.readouterr().err

    os.makedirs(network_commands.assets_mod.recon_dir(workspace), exist_ok=True)
    with open(network_commands.assets_mod.external_view_file(workspace), "w") as handle:
        json.dump(
            {
                "endpoints": [
                    {"name": "shared.example.com", "aliases": []},
                    {"name": "other.example.com", "aliases": ["shared.example.com"]},
                ]
            },
            handle,
        )
    ambiguous = network_commands.cmd_perimeter_view(Namespace(host="shared.example.com", schema=False), context)
    ambiguous_message = capsys.readouterr().err

    assert unbuilt == 3 and "no external view" in unbuilt_message
    assert ambiguous == 3 and "other.example.com" in ambiguous_message


def test_perimeter_view_states_what_an_endpoint_record_means(isolated_dast, capsys):
    """An agent classifying an endpoint needs what the fields mean, and a copy of that beside the code drifts
    from it — three rows of the hand-written table this replaces were wrong in the commit that added them.
    """
    network_commands.cmd_perimeter_view(Namespace(host="", schema=True), None)

    schema = json.loads(capsys.readouterr().out)

    written = {
        "name",
        "aliases",
        "ips",
        "ports",
        "non_web_ports",
        "vulns",
        "cpes",
        "role",
        "aws_owned",
        "cloudfront_alias",
        "keyword",
        "score",
    }
    assert written <= set(schema["properties"])
    assert all(schema["properties"][field].get("description") for field in written)
    assert "NOT an alias relation" in schema["properties"]["role"]["description"]


def test_perimeter_view_refuses_a_call_that_names_no_host(isolated_dast, capsys):
    """The one refusal that separates "you gave me no host" from "that host is not an endpoint" — the second
    read as the first would be a claim about external reachability that nothing measured.
    """
    refusal = network_commands.cmd_perimeter_view(
        Namespace(host="", schema=False),
        Namespace(operator_workspace_dir=isolated_dast.env["DAST_OPERATOR_WORKSPACE"]),
    )

    assert refusal == 3 and "pass --host" in capsys.readouterr().err


def test_subfinder_keeps_what_a_chunk_streamed_before_it_was_cut_loose(monkeypatch, tmp_path):
    """A chunk cut loose contributes the names it had already found, under a cap that only cuts a hang.

    Enumeration takes as long as its seed list is long, so any tuned wall-clock cap fires on work that
    is merely large — and a result held in memory is discarded with the process, collapsing the pool to
    the seed domains while the source record calls the tool merely skipped.
    """
    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    caps = []

    def fake_run(cmd, **kwargs):
        if "-up" in cmd:
            return _FakeCompletedProcess()
        caps.append(kwargs["timeout"])
        kwargs["stdout"].write("a.example.com\nb.example.com\n")
        kwargs["stdout"].flush()
        raise discovery_tools_mod.subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(discovery_tools_mod.subprocess, "run", fake_run)

    found, detail = discovery_tools_mod.enumerate_subdomains(
        ["one.example.com", "two.example.com", "three.example.com"],
        str(tmp_path),
        {"subfinder_chunk_size": 2},
    )

    assert found == {"a.example.com", "b.example.com"}
    assert "2 cut short" in detail
    assert caps == [network_commands.kernel_mod.HANG_BACKSTOP_SECONDS] * 2
    assert min(caps) >= 24 * 60 * 60


def test_perimeter_discover_keeps_the_names_a_resolver_cut_loose_had_resolved(monkeypatch, isolated_dast):
    """Resolution feeds the pool, so what it produced before being cut loose stays in the pool.

    The resolver reads every seed and every enumerated subdomain, so its wall clock follows that list;
    a run that discards its output on a cut hands assembly the seed domains alone.
    """
    monkeypatch.setattr(
        network_commands.assets_mod, "perimeter_config", lambda org: {"static_domains": ["seed.example.com"]}
    )
    monkeypatch.setattr(
        discovery_tools_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name == "dnsx" else None,
    )

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "dnsx"
        kwargs["stdout"].write("resolved.example.com\n")
        kwargs["stdout"].flush()
        raise discovery_tools_mod.subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(discovery_tools_mod.subprocess, "run", fake_run)

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace(confluence_domains_file=""))

    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assets = json.loads(fh.read())
    assert "resolved.example.com" in assets["domains"]


def test_perimeter_discover_replaces_an_older_runs_subdomains_instead_of_resolving_them_again(
    monkeypatch, isolated_dast
):
    """An enumeration that found nothing leaves no older run's names behind for the resolution step.

    The recon directory outlives a run. A subdomain file kept from a previous discovery is read by
    the resolution step exactly like a fresh one, so the pool would carry names this run never
    enumerated — while the source record beside it says subfinder was skipped.
    """
    monkeypatch.setattr(
        network_commands.assets_mod, "perimeter_config", lambda org: {"static_domains": ["seed.example.com"]}
    )
    monkeypatch.setattr(
        discovery_tools_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name == "subfinder" else None,
    )
    monkeypatch.setattr(discovery_tools_mod.subprocess, "run", lambda cmd, **kwargs: _FakeCompletedProcess())
    recon_dir = isolated_dast.root / "dast" / "operator-workspace" / "perimeter" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "subfinder-subs.txt").write_text("stale.example.com\n", encoding="utf-8")

    out_path = isolated_dast.load_command("perimeter-discover")(Namespace(confluence_domains_file=""))

    with open(os.path.splitext(out_path)[0] + ".json", encoding="utf-8") as fh:
        assets = json.loads(fh.read())
    assert "stale.example.com" not in assets["domains"]
    assert "seed.example.com" in assets["domains"]
    assert (recon_dir / "subfinder-subs.txt").read_text(encoding="utf-8") == ""


def test_each_source_says_what_it_contributed_and_why_where_the_operator_reads_it(monkeypatch, isolated_dast, capsys):
    """The stage runner turns these prints into the run's durable events, so they ARE the operator log.

    Recorded only, the reasons reach `sources.json` and no operator: a whole run's log said a source was
    skipped and never why, and a step that occupies tens of minutes said nothing at all while it ran.
    """
    monkeypatch.setattr(
        network_commands.assets_mod,
        "perimeter_config",
        lambda org: {
            "route53_profile": "some-profile",
            "confluence_pages": [
                {
                    "id": "789",
                    "name": "renamed-column",
                    "extraction": {
                        "type": "table-columns",
                        "headers": ["Domain"],
                    },
                }
            ],
        },
    )
    monkeypatch.setattr(discovery_tools_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        discovery_tools_mod.subprocess,
        "run",
        lambda cmd, **kwargs: _FakeCompletedProcess(returncode=255),
    )

    class FakeConfluence:
        def confluence_page(self, page_id):
            del page_id
            return {
                "version": {"number": 3},
                "body": {
                    "storage": {
                        "value": ("<table><tr><th>Domain Name</th></tr><tr><td>owned.example.com</td></tr></table>")
                    }
                },
            }

    monkeypatch.setattr(
        discovery_confluence_mod.atlassian_mod,
        "client_from_org",
        lambda org, service, **kwargs: FakeConfluence(),
    )
    # No run ledger, so the route53 failure records the loss instead of raising its declared gate —
    # this case is about what the operator reads, and the gate has its own case above.
    context = Namespace(operator_workspace_dir=isolated_dast.env["DAST_OPERATOR_WORKSPACE"], org={})

    network_commands.cmd_perimeter_discover(Namespace(), context)

    out = capsys.readouterr().out
    # Announced before it runs, so a long step is visible while it is happening.
    assert "route53: starting" in out
    assert "confluence-page-789: starting" in out
    # And each outcome carries the reason a reader acts on.
    assert "route53: skipped — list-hosted-zones failed: exit 255" in out
    assert "no column named Domain" in out and "page has Domain Name" in out
    assert "pool built WITHOUT" in out and "route53 (list-hosted-zones failed" in out


def test_a_configured_column_the_page_does_not_have_names_itself_and_what_the_page_has(monkeypatch):
    """A renamed inventory column costs the pool every domain it held, silently.

    Extraction matches a configured name against the page's own headers, so a column renamed upstream
    yields no cell — which must be distinguished from an empty page by naming the missing header.
    """
    page = "<table><tr><th>Domain Name</th><th>Hosting</th></tr><tr><td>owned.example.com</td><td>AWS</td></tr></table>"

    missed = discovery_confluence_mod.extract_domains(
        page, {"type": "table-columns", "headers": ["Domain"]}
    )

    assert missed.domains == ()
    assert "no column named Domain" in missed.mismatch_note
    assert "Domain Name" in missed.mismatch_note, "the reason names what the page does carry"

    found = discovery_confluence_mod.extract_domains(
        page, {"type": "table-columns", "headers": ["Domain Name"]}
    )

    assert found.domains == ("owned.example.com",)
    assert found.matched_note == "via Domain Name"
    # A name the page lacks is ordinary on a configuration listing the spellings several pages use, so
    # it is not reported on a page that worked — the noise would bury the lines that matter.
    assert found.mismatch_note == ""
