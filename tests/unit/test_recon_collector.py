"""The passive recon boundary is one bounded Python operation, not a skill-owned shell workflow."""

from pathlib import Path
from types import SimpleNamespace

from dastlib import kernel, run_folder
from dastlib.recon import collector
from dastlib.scenarios.base import ScenarioStep
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.required_outputs import RequiredOutputVerifier


def _keyless_indexes(monkeypatch, *, addresses=("198.51.100.2",), records=None):
    """Stand in for the public DoH resolvers and Shodan's InternetDB, which no client mediates."""
    monkeypatch.setattr(
        collector.internet_view_mod, "resolve_public", lambda _name: ([], list(addresses)))
    answers = records if records is not None else {
        address: {"ports": [443], "cpes": [], "vulns": [], "hostnames": ["edge.example.com"]}
        for address in addresses
    }
    monkeypatch.setattr(
        collector.internet_view_mod, "observed_ports", lambda address: answers.get(address))


def test_blackbox_collection_runs_all_passive_sources_and_redacts_one_artifact(tmp_path, monkeypatch):
    calls = []
    events = []

    monkeypatch.setattr(collector.shutil, "which", lambda name: f"/tools/{name}")
    _keyless_indexes(monkeypatch)

    def run(command, **kwargs):
        calls.append((command, kwargs.get("input", "")))
        name = command[0].rsplit("/", 1)[-1]
        outputs = {
            "subfinder": "API.Example.COM\napi.example.com\n",
            "assetfinder": "cdn.example.com\n",
            "curl": '[{"name_value":"crt.example.com\\n*.wild.example.com"}]',
            "shodan": "198.51.100.2 example.com\n",
            "gh": '[{"path":"config/app.yml","repository":"org/repo"}]\n',
            "gau": "https://example.com/reset?token=supersecret&next=/home#fragment\n",
            "waybackurls": "https://example.com/old?id=42\n",
        }
        return SimpleNamespace(returncode=0, stdout=outputs[name], stderr="")

    monkeypatch.setattr(collector.subprocess, "run", run)
    payload = collector.collect(
        runs_dir=str(tmp_path),
        run_id="run-1",
        target="example",
        scenario_type="blackbox",
        hosts=("https://Example.COM/path", "example.com"),
        redactor=ProjectRedactor((("supersecret", "credentials.api_key"),), ()),
        event=lambda operation, message, level: events.append((operation, message, level)),
    )

    assert payload["hosts"] == ["example.com"]
    # No client for the Internet-view source: it is absent from this list because it is asked over HTTP.
    assert [row[0][0] for row in calls] == [
        "/tools/subfinder", "/tools/assetfinder", "/tools/curl", "/tools/shodan",
        "/tools/gh", "/tools/gau", "/tools/waybackurls"]
    assert calls[-1][1] == "example.com\n"
    gau = next(row for row in payload["sources"] if row["source"].startswith("gau:"))
    assert gau["items"] == ["https://example.com/reset?token=&next="]
    assert "supersecret" not in Path(
        run_folder.artifact_file(str(tmp_path), "run-1", "recon-collection.json")
    ).read_text(encoding="utf-8")
    assert events[-1][0] == "stage-completed"
    assert "8/8 sources complete" in events[-1][1]


def test_missing_passive_clients_are_visible_degradation_not_empty_success(tmp_path, monkeypatch):
    events = []
    monkeypatch.setattr(collector.shutil, "which", lambda _name: None)
    _keyless_indexes(monkeypatch)

    payload = collector.collect(
        runs_dir=str(tmp_path),
        run_id="run-2",
        target="source-app",
        scenario_type="source-driven",
        hosts=("app.example",),
        redactor=ProjectRedactor((), ()),
        event=lambda operation, message, level: events.append((operation, message, level)),
    )

    assert [row["source"].split(":", 1)[0] for row in payload["sources"]] == [
        "subfinder", "assetfinder", "certificate-transparency", "shodan", "shodan-internetdb",
        "public-repositories", "gau", "wayback",
    ]
    # An empty PATH costs the seven client-backed sources and nothing else: the keyless one needs no
    # client, so it still answers — which is what keeps a toolless host from reading as no attack surface.
    assert {row["status"] for row in payload["sources"] if row["source"] != "shodan-internetdb:app.example"} \
        == {"unavailable"}
    internetdb = next(
        row for row in payload["sources"] if row["source"] == "shodan-internetdb:app.example")
    assert internetdb["status"] == "complete" and internetdb["count"] == 1
    assert sum(operation == "stage-degraded" for operation, _message, _level in events) == 7
    assert events[-1][0] == "stage-completed"
    assert "1/8 sources complete" in events[-1][1]


def _collected(tmp_path, monkeypatch, run_id):
    monkeypatch.setattr(collector.shutil, "which", lambda _name: None)
    payload = collector.collect(
        runs_dir=str(tmp_path), run_id=run_id, target="example", scenario_type="blackbox",
        hosts=("example.com",), redactor=ProjectRedactor((), ()),
    )
    return next(
        row for row in payload["sources"] if row["source"] == "shodan-internetdb:example.com")


def test_the_internet_wide_scanner_answer_needs_no_vendor_account(tmp_path, monkeypatch):
    """The question a scanner index answers — what is reachable on this host's addresses from outside —
    is asked of a keyless endpoint, so a run gets it without an operator holding a scanner account.

    An address the index has no record of is recorded as such: absence of evidence is not a closed host,
    and collapsing the two would let a run claim exposure it never measured either way.
    """
    _keyless_indexes(
        monkeypatch,
        addresses=("198.51.100.2", "198.51.100.3"),
        records={
            "198.51.100.2": {
                "ports": [80, 443], "cpes": ["cpe:/a:nginx:nginx"], "vulns": ["CVE-2024-0001"],
                "hostnames": ["edge.example.com"],
            },
            "198.51.100.3": {
                "ports": [], "vulns": [], "cpes": [], "hostnames": [], "no_record": True,
            },
        },
    )

    row = _collected(tmp_path, monkeypatch, "run-idb")

    assert row["status"] == "complete"
    assert row["items"] == [
        "198.51.100.2 ports=80,443 cpes=cpe:/a:nginx:nginx vulns=CVE-2024-0001"
        " hostnames=edge.example.com",
        "198.51.100.3 no-record",
    ]


def test_an_unresolvable_host_fails_its_internet_view_rather_than_reporting_an_empty_one(
        tmp_path, monkeypatch):
    """`resolve_public` answers None for "every resolver failed" and [] for "the name has no address".
    Reporting both as a complete source with no items is the empty-success defect this module guards.
    """
    monkeypatch.setattr(collector.internet_view_mod, "resolve_public", lambda _name: (None, None))

    row = _collected(tmp_path, monkeypatch, "run-idb-down")

    assert row["status"] == "failed"
    assert row["detail"] == "every public DoH resolver failed"


def test_an_index_that_answered_for_no_address_is_a_failed_source_not_an_empty_one(
        tmp_path, monkeypatch):
    """A source that cannot fail reports success, and a suppressed index then reads as a host with
    nothing exposed. The resolver branch already keeps those apart; so must this one."""
    _keyless_indexes(
        monkeypatch, addresses=("198.51.100.2", "198.51.100.3"),
        records={},                       # every lookup answers None: the index is unreachable
    )

    row = _collected(tmp_path, monkeypatch, "run-idb-blind")

    assert row["status"] == "failed"
    assert row["count"] == 0
    assert "all 2 address(es)" in row["detail"]


def test_recon_step_rejects_a_torn_or_semantically_empty_artifact(tmp_path):
    run_id = "run-3"
    path = Path(run_folder.artifact_file(str(tmp_path), run_id, "recon-collection.json"))
    path.parent.mkdir(parents=True)
    step = ScenarioStep(
        id="test:recon", phase="0", handler_id="collect-recon",
        completion="artifact:artifacts/recon-collection.json")

    kernel.jdump(path, {"hosts": [], "sources": [], "passive_only": True})
    assert RequiredOutputVerifier(str(tmp_path)).step_settled(run_id, step) is False

    kernel.jdump(path, {
        "hosts": ["example.com"],
        "sources": [{"source": "gau:example.com", "status": "unavailable"}],
        "passive_only": True,
    })
    assert RequiredOutputVerifier(str(tmp_path)).step_settled(run_id, step) is True
