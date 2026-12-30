import json
import re
import types

import pytest
from dastlib import aist_export as aist_export_mod
from dastlib.domain import check_result_models as check_result_models_mod, finding_models as finding_models_mod
from dastlib.findings import aist_models as aist_models_mod
from dastlib.integration_contract import DastRunState
from dastlib.run import repair as repair_mod

from tests.conftest import completed_check_job, register_plan_rows, write_check_plan


def test_projection_validation_accepts_the_publishable_shape_and_names_each_invalid_field(isolated_dast):
    aist_export = aist_export_mod
    valid = {
        "title": "t", "severity": "High", "description": "d",
        "item": "exact finding item", "target": "api.example.test", "check_id": "AUTH-1",
    }
    assert aist_export.validate_generic_finding(valid) == []
    assert (
        aist_export.validate_generic_finding(
            {**valid, "endpoints": [{"protocol": "https", "host": "127.0.0.1", "path": "rest/v3/login/sessions"}]}
        )
        == []
    )

    invalid = (
        ({"title": "t"}, ("missing required field",)),
        ({**valid, "severity": "Extreme", "prod_status": "maybe"}, ("severity", "prod_status")),
        (
            {
                **valid,
                "severity": {"label": "High", "score": 8.3},
                "prod_status": ["prod-safe"],
            },
            ("severity", "prod_status"),
        ),
        (
            {
                **valid,
                "impact": "one giant string",
                "endpoints": "https://host/x",
                "steps_to_reproduce": "one giant string",
                "references": "CWE-79",
            },
            (
                "impact must be a list",
                "endpoints must be a list",
                "steps_to_reproduce must be a list",
                "references must be a list",
            ),
        ),
        (
            {
                **valid,
                "endpoints": ["https://127.0.0.1:7001/rest/v3/login/sessions"],
            },
            ("structured endpoint mappings",),
        ),
    )
    for projection, expected_fragments in invalid:
        errors = aist_export.validate_generic_finding(projection)
        for fragment in expected_fragments:
            assert any(fragment in error for error in errors), (fragment, errors)


def test_unique_id_from_tool_excludes_run_id_for_cross_run_dedup(isolated_dast):
    aist_export = aist_export_mod
    # Re-recording the exact item through different registered work must not duplicate the AIST finding.
    a = aist_export.unique_id_from_tool(
        "AUTHZ-bookmark", "Read of another sample user's bookmark label", "api.example.test")
    b = aist_export.unique_id_from_tool(
        "AGENT-follow-up", "Read of another sample user's bookmark label", "api.example.test")
    assert a == b
    assert a != aist_export.unique_id_from_tool(
        "AUTHZ-bookmark", "A different finding", "api.example.test")
    assert a != aist_export.unique_id_from_tool(
        "AUTHZ-bookmark", "Read of another sample user's bookmark label", "admin.example.test")
    with pytest.raises(ValueError, match="check_id must be nonblank"):
        aist_export.unique_id_from_tool("", "Some finding", "api.example.test")


def _write_curated_report(
    isolated_dast, program, run_id, item, inconclusive=False, *, asset="", payload=None,
):
    slug = re.sub(r"[^a-z0-9]+", "-", item.lower()).strip("-")[:60]
    suffix = "_inconclusive" if inconclusive else ""
    report_dir = isolated_dast.reports_dir / program
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{run_id}_{slug}{suffix}.html").write_text("<html>fixture</html>", encoding="utf-8")
    if payload is not None:
        (report_dir / f"{run_id}_{slug}{suffix}.json").write_text(
            json.dumps({**payload, "source_item": item, "asset": asset}), encoding="utf-8",
        )


def _write_registered_check(run_dir, *, check_id, item, target):
    register_plan_rows(run_dir, check_id, item=item, target=target, origin="test-floor")


def test_assemble_finding_renders_text_fields_and_tags(isolated_dast):
    aist_export = aist_export_mod

    projection = {
        "findings": [
            {
                "title": "Missing ownership check on a toy bookmark",
                "severity": "High",
                "description": "redacted description",
                "mitigation": "…",
                "impact": ["redacted impact bullet one", "redacted impact bullet two"],
                "steps_to_reproduce": [{
                    "action": "do X", "request": "GET /x", "response": "200\nid=7", "meaning": "It is served.",
                    "from_seqs": [4],
                }],
                "blocking_precondition": ["An administrator account"],
                    "references": ["CWE-639", "CVE-2024-12345", "JIRA-123"],
                    "cwe": 639,
                    "vulnerability_ids": ["CVE-2024-12345"],
                "cvssv3": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                "cvssv3_score": "6.5",
                "endpoints": [{
                    "protocol": "https", "host": "host", "path": "toy/bookmarks/red",
                }],
                "param": "<redacted>",
                "payload": "<redacted>",
                "check_id": "AUTHZ-bookmark",
                "item": "Cross-tenant BOLA",
                "target": "api.example.test",
                "prod_status": "prod-vulnerable",
            }
        ],
    }
    finding, errors = aist_export.assemble_finding(
        projection["findings"][0],
    )
    assert errors == []
    # The references are the author's own: a link to the engine's internal report host is not added.
    assert finding["references"] == "CWE-639\nCVE-2024-12345\nJIRA-123"
    assert finding["vulnerability_ids"] == ["CVE-2024-12345"]
    assert finding["impact"] == "- redacted impact bullet one\n- redacted impact bullet two"
    # The platform decides how a step looks; the run's own sequence numbers name nothing its reader can open.
    assert finding["steps_to_reproduce"] == [
        {"action": "do X", "request": "GET /x", "response": "200\nid=7", "meaning": "It is served."},
    ]
    assert finding["blocking_precondition"] == ["An administrator account"]
    assert finding["cvssv3_score"] == 6.5
    # A source location is not published: no finding field feeds one. `sast_source_*` would be a SAST
    # taint source/sink pair, which does not fit a `dynamic_finding=True` DAST result either.
    assert "file_path" not in finding and "line" not in finding
    assert "sast_source_file_path" not in finding and "sast_source_line" not in finding
    assert finding["dynamic_finding"] is True
    # tags: always "dast" plus the production verdict, never the program name or a free-text marker.
    assert finding["tags"] == ["dast", "prod-vulnerable"]
    assert finding["unique_id_from_tool"] == aist_export.unique_id_from_tool(
        "another-registered-check", "Cross-tenant BOLA", "api.example.test")
    # AIST's canonical dedupe reads vuln_id_from_tool (a DIFFERENT field) as its cross-run
    # matching key — same value as unique_id_from_tool, since DAST has no separate rule id.
    assert finding["vuln_id_from_tool"] == finding["unique_id_from_tool"]
    # Internal projection keys never leak into the final envelope.
    assert "item" not in finding and "check_id" not in finding
    assert "prod_status" not in finding


def test_cmd_export_findings_end_to_end(isolated_dast):
    isolated_dast.run("init")
    _write_curated_report(
        isolated_dast,
        "ownfamily",
        "run-1",
        "Cross-tenant BOLA",
        asset="api.example.test",
        payload={
            "target": "ownfamily",
            "title": "Cross-tenant BOLA",
            "severity": {"label": "High", "score": 8.1},
            "summary": "A caller can read another tenant's records.",
            "references": ["CWE-639", "CVE-2026-12345"],
            "cwe": 639,
            "vulnerability_ids": ["CVE-2026-12345"],
            "endpoints": [{
                "protocol": "https", "host": "api.example.test", "path": "v1/records",
            }],
            "steps": [{"action": "request another tenant", "request": "curl https://api.example.test/v1/records"}],
        },
    )

    run_dir = isolated_dast.history_dir / "runs" / "run-1"
    (run_dir / "snapshot").mkdir(parents=True)
    # The shape a multi-repo product ships: one declared key, and a run that records a head for a second
    # repository its `sources[]` name and for a third it could not read.
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "ownfamily", "product_family": "ownfamily", "repository_keys": ["core"]}),
        encoding="utf-8",
    )
    (run_dir / "snapshot" / "source-heads.json").write_text(
        json.dumps({"core": "a" * 40, "storefront": "b" * 40, "docs": ""}), encoding="utf-8"
    )
    (run_dir / "check_results.json").write_text(json.dumps([{
        "title": "ignored verdict title",
        "status": "vuln",
        "reasoning": "confirmed",
        "check_id": "AUTHZ-bookmark",
        "item": "Cross-tenant BOLA",
        "target": "api.example.test",
    }]), encoding="utf-8")
    _write_registered_check(
        run_dir,
        check_id="AUTHZ-bookmark",
        item="Cross-tenant BOLA",
        target="api.example.test",
    )
    result = isolated_dast.run("export-findings", "run-1", "--format", "generic-aist")
    assert "exported 1 finding(s)" in result.stdout

    report_path = run_dir / "generic-aist-report.json"
    with open(report_path, encoding="utf-8") as fh:
        envelope = json.load(fh)
    assert envelope["type"] == "DAST Autonomous Scan"
    assert envelope["findings"][0]["title"] == "Cross-tenant BOLA"
    assert envelope["findings"][0]["vulnerability_ids"] == ["CVE-2026-12345"]
    assert envelope["findings"][0]["endpoints"] == [{
        "protocol": "https", "host": "api.example.test", "path": "v1/records",
    }]
    assert envelope["findings"][0]["unique_id_from_tool"] == \
        envelope["findings"][0]["vuln_id_from_tool"]
    # A single declared key keeps the flat shape, and what travels is that key alone: a repository the
    # integration was not given refuses the whole report, and an unread head is not a revision.
    assert envelope["dast_run_metadata"]["source_commits"] == {"core": "a" * 40}
    assert envelope["version"] == "core@" + "a" * 12


#: A product whose family folder differs from its target name, so a case asserting where a report lands
#: is asserting the resolution and not the name it passed in. Invented here: no case may name a target
#: this product really scans.
OWN_FAMILY_SPEC = """\
name: ownfamily
description: Synthetic product filed under a family of its own.
component_type: api-backend
product_family: twofamily
environments:
  default_tier: test
  test: {rules: full, addresses: {app: "https://qa.example.test"}}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""


def test_same_item_on_two_assets_keeps_two_reports_and_two_aist_findings(isolated_dast):
    """One vulnerability class can reproduce on two in-scope assets; neither report may replace the other."""
    isolated_dast.run("init")
    isolated_dast.add_target("ownfamily", OWN_FAMILY_SPEC)
    item = "Cross-tenant BOLA"
    assets = ("api-a.example.test", "api-b.example.test")
    for index, asset in enumerate(assets, start=1):
        finding_path = isolated_dast.root / f"finding-{index}.json"
        finding_path.write_text(json.dumps({
            "target": "ownfamily",
            "title": f"{item} on asset {index}",
            "asset": asset,
                "severity": {"label": "High", "score": 8.1},
                "cwe": 639,
                "endpoints": [{
                    "protocol": "https", "host": asset, "path": "v1/records/{id}",
                }],
                "summary": f"The same authorization defect reproduced on {asset}.",
            "source_item": item,
        }), encoding="utf-8")
        isolated_dast.run("set-finding", "run-two-assets", "--file", str(finding_path))

    report_dir = isolated_dast.reports_dir / "twofamily"
    assert len(list(report_dir.glob("run-two-assets_cross-tenant-bola-*.html"))) == 2

    run_dir = isolated_dast.history_dir / "runs" / "run-two-assets"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "check_results.json").write_text(json.dumps([
        {
            "status": "vuln",
            "reasoning": "confirmed",
            "item": item,
            "target": asset,
            "check_id": f"BOLA-{index}",
        }
        for index, asset in enumerate(assets, start=1)
    ]), encoding="utf-8")
    write_check_plan(run_dir, [
        {"id": f"BOLA-{index}", "origin": "test-floor", "item": item, "target": asset}
        for index, asset in enumerate(assets, start=1)
    ])

    isolated_dast.run("export-findings", "run-two-assets", "--format", "generic-aist")
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text(encoding="utf-8"))
    assert len(envelope["findings"]) == 2
    assert len({row["unique_id_from_tool"] for row in envelope["findings"]}) == 2
    # Each finding carries its own asset's text, and the references field is present though the author gave none.
    assert {row["description"] for row in envelope["findings"]} == {
        f"The same authorization defect reproduced on {asset}." for asset in assets
    }
    assert all(row["references"] == "" for row in envelope["findings"])


def test_a_run_with_no_findings_exports_an_empty_envelope_rather_than_refusing(isolated_dast):
    """A run with no reportable verdicts still owes an unambiguous empty integration envelope."""
    isolated_dast.run("init")
    (isolated_dast.history_dir / "runs" / "run-2").mkdir(parents=True)

    result = isolated_dast.run("export-findings", "run-2", "--format", "generic-aist", check=False)

    assert result.returncode == 0
    envelope = json.loads((isolated_dast.history_dir / "runs" / "run-2" / "generic-aist-report.json").read_text())
    assert envelope["findings"] == []


def test_the_envelope_names_the_stand_the_run_ranked_against_its_trigger(isolated_dast):
    """The integrator reads which deployed version answered its request, and how it was admitted."""
    from dastlib.stand_selection import (
        DEFAULT_BRANCH_FRESHEST,
        GitRelation,
        StandCandidate,
        StandSelection,
    )

    # Built by the producer the run uses, so a rename of a wire key fails this case rather than
    # silently publishing nothing.
    selection = StandSelection(
        winner=StandCandidate(
            stand_id="test", source_commits={"storefront": "d" * 40}),
        relation=GitRelation.DIVERGENT,
        distance=None,
        exclusions=(),
        fallback=DEFAULT_BRANCH_FRESHEST,
    )
    isolated_dast.run("init")
    run_dir = isolated_dast.history_dir / "runs" / "run-ranked"
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "snapshot" / "source-heads.json").write_text(
        json.dumps({"storefront": "d" * 40}), encoding="utf-8")
    (run_dir / "work" / "launch.json").write_text(
        json.dumps({"host_resolution": {"selected_stand": selection.to_wire()}}), encoding="utf-8")

    result = isolated_dast.run("export-findings", "run-ranked", "--format", "generic-aist", check=False)

    assert result.returncode == 0
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text())
    metadata = envelope["dast_run_metadata"]
    assert metadata["source_commits"] == {"storefront": "d" * 40}
    assert metadata["stand_selection"] == {
        "stand_id": "test", "relation": "divergent", "distance": None,
        "fallback": "default-branch-freshest", "rule": "git-ancestry",
    }


def test_the_envelope_publishes_only_the_selection_keys_the_engine_names(isolated_dast):
    """A key a later writer adds to the stored record travels nowhere until it is named."""
    isolated_dast.run("init")
    run_dir = isolated_dast.history_dir / "runs" / "run-extra-keys"
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "launch.json").write_text(
        json.dumps({
            "host_resolution": {
                "selected_stand": {
                    "stand_id": "test", "relation": "divergent", "distance": None,
                    "fallback": "", "mode": "spoofed", "note": "not published",
                },
            },
        }),
        encoding="utf-8",
    )

    result = isolated_dast.run(
        "export-findings", "run-extra-keys", "--format", "generic-aist", check=False)

    assert result.returncode == 0
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text())
    assert envelope["dast_run_metadata"]["stand_selection"] == {
        "stand_id": "test", "relation": "divergent", "distance": None, "fallback": "",
    }


def test_an_envelope_for_a_scenario_that_ranks_no_stand_omits_the_selection(isolated_dast):
    isolated_dast.run("init")
    run_dir = isolated_dast.history_dir / "runs" / "run-standless"
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "launch.json").write_text(
        json.dumps({"host_resolution": {"selected_stand": {"mode": "none"}}}), encoding="utf-8")

    result = isolated_dast.run("export-findings", "run-standless", "--format", "generic-aist", check=False)

    assert result.returncode == 0
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text())
    assert "stand_selection" not in envelope["dast_run_metadata"]


def test_cmd_export_findings_invalid_format_rejected_by_argparse(isolated_dast):
    result = isolated_dast.run("export-findings", "run-1", "--format", "bogus", check=False)
    assert result.returncode != 0


def test_validate_generic_finding_refuses_a_key_the_format_spec_does_not_declare(isolated_dast):
    """An undeclared key used to reach the published envelope unredacted.

    Assembly copies the validated projection minus its internal identity keys. Redaction is applied per field
    the format spec declares, so a key it does not name carries no redaction instruction (`A29`).
    """
    aist_export = aist_export_mod
    valid = {"title": "t", "severity": "High", "description": "d"}

    errors = aist_export.validate_generic_finding({**valid, "operator_notes": "internal password: hunter2"})
    assert any("undeclared field(s)" in e and "operator_notes" in e for e in errors), errors

    # A near-miss spelling of a real field is the likelier case than an invented one, and it is refused for
    # the same reason: the envelope would carry `steps_to_repro` verbatim and the spec names no such field.
    errors = aist_export.validate_generic_finding({**valid, "steps_to_repro": ["one"]})
    assert any("steps_to_repro" in e for e in errors), errors


def test_validate_generic_finding_accepts_every_field_the_format_spec_declares(isolated_dast):
    """The other half of the case above, which is what makes it safe to reject.

    Asserted over the whole declared set rather than a sample: a rejection rule tested only on the key it was
    written for passes while refusing a field the spec allows, and the failure lands in an export at the end
    of a run.
    """
    aist_export = aist_export_mod
    projection = {
        "title": "t",
        "severity": "High",
        "description": "d",
        "item": "i",
        "target": "api.example.test",
        "check_id": "c",
        "prod_status": "prod-vulnerable",
        "impact": ["x"],
        "mitigation": "m",
        "steps_to_reproduce": [{"action": "s"}],
        "blocking_precondition": ["An account"],
        "references": ["CVE-2026-0001"],
        "cwe": 79,
        "vulnerability_ids": ["CVE-2026-0001"],
        "cvssv3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvssv3_score": 7.5,
        "endpoints": [{"protocol": "https", "host": "example.test", "path": "a"}],
        "param": "q",
        "payload": "'",
        "service": "http",
        "component_name": "example-api",
        "component_version": "1.2.3",
    }
    assert set(projection) == set(aist_export.GENERIC_FINDING_FIELDS), (
        "this case no longer covers every declared field: "
        f"missing {sorted(set(aist_export.GENERIC_FINDING_FIELDS) - set(projection))}, "
        f"extra {sorted(set(projection) - set(aist_export.GENERIC_FINDING_FIELDS))}"
    )
    assert aist_export.validate_generic_finding(projection) == []


def test_a_reportable_verdict_with_missing_check_id_exports_typed_provenance_failure(isolated_dast):
    isolated_dast.run("init")
    run_dir = isolated_dast.history_dir / "runs" / "run-3"
    run_dir.mkdir(parents=True)
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "target": "https://acme.example.test",
                    "item": "AUTHZ bypass",
                    "status": "vuln",
                    "reasoning": "confirmed",
                },
            ]
        ),
        encoding="utf-8",
    )

    result = isolated_dast.run("export-findings", "run-3", "--format", "generic-aist", check=False)

    assert result.returncode != 0
    assert "PARTIAL" in result.stderr
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text(encoding="utf-8"))
    assert envelope["findings"] == []
    assert envelope["dast_run_metadata"]["excluded_findings"] == [{
        "validation_codes": ["CHECK_PROVENANCE_INVALID"],
    }]
    assert aist_export_mod.repairable_primary_finding_destinations(
        isolated_dast.history_dir / "runs", "run-3",
    ) == ()


def test_a_short_envelope_is_not_a_complete_delivery_whatever_its_metadata_says():
    """Completeness is read from what the delivery excluded, not from a flag a later writer sets — the
    flag is written at finalization and would otherwise default to complete for the whole run."""
    validation = aist_export_mod.validate_report({
        "findings": [],
        "dast_run_metadata": {
            "findings_complete": True,
            "excluded_findings": [{"finding_ref": "agent-1", "validation_codes": ["X"]}],
            "excluded_findings_total": 1,
            "excluded_findings_truncated": False,
        },
    })

    assert validation.findings_complete is False


def test_an_authorised_repair_destination_is_a_report_the_repair_packet_can_open(isolated_dast):
    """A Phase-8 repair may write one file, and the file it may write is one that exists.

    The destination and the source the repair packet resolves from it are two answers to one question, so
    this drives both owners and requires them to meet.
    """
    isolated_dast.run("init")
    run_id = "run-repair-destination"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "snapshot").mkdir(parents=True, exist_ok=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "estate", "product_family": "estate", "tier": "external"}),
        encoding="utf-8",
    )
    _write_curated_report(
        isolated_dast,
        "estate",
        run_id,
        "Cross-tenant BOLA",
        # The finding names the exact asset it was proved on; the verdict speaks for the target as a
        # whole. A destination predicted from the verdict names neither this file nor any other.
        asset="tenant-7.link.example.test",
        payload={
            "target": "estate",
            "title": "Cross-tenant BOLA",
            "severity": {"label": "High", "score": 8.1},
            "summary": "A caller can read another tenant's records.",
            "cwe": 639,
            "service": "https",
            "component_version": "a version told as a sentence, " * 5,
            # Carried the way publication carries it: the slot the engine mints for the verdict.
            "source_verdict_id": check_result_models_mod.assigned_verdict_id("link.example.test", "NET-bola"),
        },
    )
    (run_dir / "check_results.json").write_text(json.dumps([{
        "status": "vuln",
        "reasoning": "confirmed",
        "item": "Cross-tenant BOLA",
        "target": "link.example.test",
        "check_id": "NET-bola",
    }]), encoding="utf-8")
    (run_dir / "generic-aist-report.json").write_text(json.dumps({
        "type": "DAST Autonomous Scan",
        "findings": [],
        "dast_run_metadata": {
            "run_id": run_id,
            "source_commits": {},
            "excluded_findings": [
                {"check_id": "NET-bola", "validation_codes": ["INVALID_FIELD_VALUE"]},
            ],
        },
    }), encoding="utf-8")

    destinations = aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir),
    )

    assert len(destinations) == 1, destinations
    # Another verdict of the same check is what was left out; this one the delivery carries, under the key
    # its verdict was published with.
    verdicts = json.loads((run_dir / "check_results.json").read_text(encoding="utf-8"))
    verdicts[0]["finding_key"] = "dast-finding-published"
    (run_dir / "check_results.json").write_text(json.dumps(verdicts), encoding="utf-8")
    envelope = json.loads((run_dir / "generic-aist-report.json").read_text(encoding="utf-8"))
    envelope["findings"] = [{"unique_id_from_tool": "dast-finding-published"}]
    (run_dir / "generic-aist-report.json").write_text(json.dumps(envelope), encoding="utf-8")
    assert aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir)) == ()
    assert destinations[0].startswith("finding-reports/estate/"), (
        "the repair was pointed at a program other than the one the run's findings are filed under")
    assert repair_mod.authoritative_primary_source_path(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir), destinations[0],
    ) == str(isolated_dast.reports_dir / "estate" / f"{run_id}_cross-tenant-bola.json"), (
        "the authorised destination is not the report the repair packet resolves from it")


def test_a_staged_report_is_authorised_under_the_program_it_would_be_published_in(isolated_dast):
    """A staged candidate answers for a target whose name is not its product family.

    A staged report-writer input is the ONLY candidate there is when a publication never completed,
    which is the case a Phase-8 repair exists for. Addressed by the finding's own `target` rather than
    by the run's program, it matched no destination on any target whose `product_family` differs from
    its name. Empty authorization would prevent repair of an incomplete envelope.

    The two names differ here on purpose so the case distinguishes the two resolution paths.
    """
    isolated_dast.run("init")
    run_id = "run-staged-only"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "snapshot").mkdir(parents=True, exist_ok=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "cams-edge", "product_family": "cams", "tier": "test"}),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(json.dumps([{
        "status": "vuln",
        "reasoning": "confirmed",
        "item": "Tenant boundary",
        "target": "cams-edge.example.test",
        "check_id": "BOLA",
    }]), encoding="utf-8")
    # Staged and never published: no sidecar exists under the reports tree for this finding.
    staged = run_dir / "_finding_tenant.json"
    staged.write_text(json.dumps({
        "target": "cams-edge",
        "title": "Tenant boundary",
        "asset": "cams-edge.example.test",
        "severity": {"label": "High", "score": 8.1},
        "summary": "A caller can read another tenant's records.",
        "cwe": 639,
        "service": "https",
        "source_item": "Tenant boundary",
        "source_verdict_id": check_result_models_mod.assigned_verdict_id("cams-edge.example.test", "BOLA"),
    }), encoding="utf-8")
    (run_dir / "generic-aist-report.json").write_text(json.dumps({
        "type": "DAST Autonomous Scan",
        "findings": [],
        "dast_run_metadata": {
            "run_id": run_id,
            "source_commits": {},
            "excluded_findings": [
                {"check_id": "BOLA", "validation_codes": ["INVALID_FIELD_VALUE"]},
            ],
        },
    }), encoding="utf-8")

    destinations = aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir),
    )

    assert len(destinations) == 1, destinations
    assert destinations[0].startswith("finding-reports/cams/"), (
        "a staged candidate was addressed by the target name rather than by the run's report program")
    assert repair_mod.authoritative_primary_source_path(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir), destinations[0],
    ) == str(staged), "the authorised destination does not resolve back to the staged input"

    # A second input for the same report leaves nothing to choose between: it stays out, and the run goes on.
    (run_dir / "_finding_tenant_again.json").write_text(staged.read_text(encoding="utf-8"), encoding="utf-8")
    assert aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), run_id, str(isolated_dast.reports_dir)) == ()


def test_a_report_with_nothing_wrong_in_it_is_not_sent_to_a_repair(isolated_dast):
    """Its verdict changed after it was written: the delivery leaves it out, and no edit of it would help."""
    isolated_dast.run("init")
    _write_curated_report(isolated_dast, "ownfamily", "run-1", "Open broker", asset="api.example.test", payload={
        "target": "ownfamily", "title": "Open broker", "severity": {"label": "High", "score": 8.1},
        "summary": "The broker accepts anyone.", "cwe": 306, "service": "https",
        "endpoints": [{"protocol": "https", "host": "api.example.test"}]})
    run_dir = isolated_dast.history_dir / "runs" / "run-1"
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "ownfamily", "product_family": "ownfamily", "tier": "external"}), encoding="utf-8")
    (run_dir / "check_results.json").write_text(json.dumps([{
        "status": "inconclusive", "hypothesis": "The broker accepts anyone.", "reasoning": "One answer was lost.",
        "check_id": "CHECK", "item": "Open broker", "target": "api.example.test"}]), encoding="utf-8")
    write_check_plan(run_dir, [
        {"id": "CHECK", "origin": "test-floor", "item": "Open broker", "target": "api.example.test"}])

    isolated_dast.run("export-findings", "run-1", "--format", "generic-aist", check=False)

    envelope = json.loads((run_dir / "generic-aist-report.json").read_text(encoding="utf-8"))
    (excluded,) = envelope["dast_run_metadata"]["excluded_findings"]
    assert excluded["validation_codes"] == ["CURATED_REPORT_INVALID"]
    assert aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), "run-1", str(isolated_dast.reports_dir)) == ()


def test_a_value_the_platform_cannot_store_excludes_only_its_own_finding_and_authorises_its_repair(isolated_dast):
    """One unstorable field must not cost the other findings, and must reach the run's repair path.

    The whole report bounces at import over one over-wide value, so the export refuses it here. The
    code it is refused under is one `_PRIMARY_REPAIR_CODES` admits and the field is one
    `REPAIRABLE_PRIMARY_FIELDS` allows, which is what turns the exclusion into repair work.
    """
    isolated_dast.run("init")
    narrated_version = (
        "sample-release-v1 (invented descriptive text exceeds the version field capacity; "
        "this fixture tests rejection of prose where a compact version identifier is required)"
    )
    assert len(narrated_version) > 100
    # Two verdicts of one check, each on its own asset.
    for item, asset, version in (
        ("Storable finding", "api.example.test", "1.2.3"),
        ("Unstorable finding", "sso.example.test", narrated_version),
    ):
        _write_curated_report(
            isolated_dast,
            "ownfamily",
            "run-1",
            item,
            asset=asset,
            payload={
                "target": "ownfamily",
                "title": item,
                "severity": {"label": "High", "score": 8.1},
                "summary": "A caller can read another tenant's records.",
                "cwe": 639,
                "service": "https",
                "component_name": "sso-service",
                "component_version": version,
            },
        )

    run_dir = isolated_dast.history_dir / "runs" / "run-1"
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "ownfamily", "product_family": "ownfamily", "tier": "external"}),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(json.dumps([
        {
            "status": "vuln",
            "reasoning": "confirmed",
            "check_id": "CHECK",
            "item": item,
            "target": asset,
        }
        for item, asset in (("Storable finding", "api.example.test"), ("Unstorable finding", "sso.example.test"))
    ]), encoding="utf-8")
    write_check_plan(run_dir, [
        {"id": "CHECK", "origin": "test-floor", "item": "Component versions", "target": ""}
    ])

    isolated_dast.run("export-findings", "run-1", "--format", "generic-aist", check=False)

    with open(run_dir / "generic-aist-report.json", encoding="utf-8") as fh:
        envelope = json.load(fh)
    published = [finding["title"] for finding in envelope["findings"]]
    assert published == ["Storable finding"], "the storable finding still ships"
    excluded = envelope["dast_run_metadata"]["excluded_findings"]
    assert [row["check_id"] for row in excluded] == ["CHECK"]
    assert excluded[0]["validation_codes"] == ["INVALID_FIELD_VALUE"]

    authorised = aist_export_mod.repairable_primary_finding_destinations(
        str(isolated_dast.history_dir / "runs"), "run-1", str(isolated_dast.reports_dir),
    )
    assert any("unstorable-finding" in destination for destination in authorised), (
        f"the exclusion did not authorise its own sidecar for repair: {authorised}"
    )
    assert not any(destination.endswith("run-1_storable-finding.json") for destination in authorised), (
        f"the finding that shipped was authorised for repair too: {authorised}"
    )


def test_every_envelope_field_is_declared_by_a_finding_field_or_minted_by_the_engine(isolated_dast):
    """A field in the envelope model that nothing feeds is dead weight nobody notices is dead."""
    from dastlib.domain import aist_envelope as aist_envelope_mod, finding_models as finding_models_mod

    fed_by_a_finding = set().union(
        *(
            aist_envelope_mod.published_sources(model)
            for model in (
                finding_models_mod.CuratedFinding,
                finding_models_mod.InconclusiveFinding,
                finding_models_mod.FindingSeverity,
            )
        )
    )
    # What the engine mints from verdict identity rather than from the finding, plus the two keys that
    # exist only inside the projection and never reach the envelope.
    minted_by_the_engine = {
        "item", "target", "check_id", "prod_status",
    }

    unfed = set(aist_export_mod.GENERIC_FINDING_FIELDS) - fed_by_a_finding - minted_by_the_engine
    assert unfed == set(), f"envelope fields nothing can fill: {sorted(unfed)}"


def test_an_inconclusive_finding_joins_its_two_reproduction_tiers_in_order(isolated_dast):
    from dastlib.domain import aist_envelope as aist_envelope_mod, finding_models as finding_models_mod

    finding = finding_models_mod.InconclusiveFinding.model_validate({
        "severity_estimate": "Medium",
        "setup_steps": [{"action": "provision the account"}],
        "repro_steps": [{"action": "replay the request"}],
        "related_finding_ids": ["F-1"],
        "business_impact": ["cross-tenant read"],
    })

    projected = aist_envelope_mod.project(finding)

    assert [step["action"] for step in projected["steps_to_reproduce"]] == [
        "provision the account",
        "replay the request",
    ]
    assert projected["severity"] == "Medium"
    # The engine's own ids name nothing the finding's reader can open.
    assert "references" not in projected
    assert projected["impact"] == ["cross-tenant read"]
    # An inconclusive finding settles no vector and offers no fix, so neither field is published.
    assert "cvssv3" not in projected and "mitigation" not in projected


def test_report_format_prints_the_contract_the_export_actually_applies(isolated_dast):
    """Two contract files send a reader to this command, so what it prints has to be the live contract.

    Generated from the field declarations rather than written beside them, which is the whole point: a
    printed limit that disagreed with the limit the export enforces would be a second answer to drift from.
    """
    contract = aist_export_mod.report_format()

    assert contract["envelope"]["name"] == "DAST"
    assert contract["envelope"]["type"] == "DAST Autonomous Scan"
    # The literal the program is owed, not the constant the printer reads: both sides resolving to one
    # object would stay green while a moved or renamed member silently changed the published contract.
    assert contract["vocabularies"]["prod_status"] == ["prod-vulnerable", "prod-safe", "prod-not-validated"]
    assert contract["vocabularies"]["severity"] == ["Critical", "High", "Medium", "Low", "Info"]

    # Every limit it prints is the limit the envelope validation refuses by, per shape.
    for envelope_field, width in aist_models_mod.PUBLISHED_WIDTHS.items():
        for shape in contract["fields"][envelope_field].values():
            assert shape["max_chars"] == width, envelope_field

    # The two shapes' differing sources are what the removed prose table used to state.
    assert contract["fields"]["impact"]["curated"]["authored_by"] == ["impact"]
    assert contract["fields"]["impact"]["inconclusive"]["authored_by"] == ["business_impact"]
    assert contract["fields"]["steps_to_reproduce"]["inconclusive"]["authored_by"] == [
        "setup_steps",
        "repro_steps",
    ]
    assert contract["fields"]["severity"]["curated"]["authored_by"] == ["severity.label"]
    assert contract["fields"]["severity"]["inconclusive"]["authored_by"] == ["severity_estimate"]

    # Guidance is declared per shape, so each shape is handed its own instructions rather than the
    # other's: an estimate and a settled grade are told different things about the same envelope field.
    assert contract["fields"]["severity"]["curated"]["guidance"] != (
        contract["fields"]["severity"]["inconclusive"]["guidance"]
    )
    assert "estimate" in contract["fields"]["severity"]["inconclusive"]["guidance"]
    assert "only consequences the reasoning states" in contract["fields"]["impact"]["inconclusive"]["guidance"]

    # A shape absent from a field publishes nothing into it: an inconclusive finding settles no vector
    # and offers no fix.
    assert set(contract["fields"]["cvssv3"]) == {"curated"}
    assert set(contract["fields"]["mitigation"]) == {"curated"}
    # The occurrence identities have no authored source at all; the engine mints them.
    assert contract["fields"]["unique_id_from_tool"]["engine"]["authored_by"] == []


def test_the_report_format_command_prints_parsable_json(isolated_dast):
    result = isolated_dast.run("report-format")

    assert json.loads(result.stdout)["fields"]["component_version"]["curated"]["max_chars"] == 100


def test_a_cve_identifier_too_wide_for_its_row_is_refused(isolated_dast):
    """`vulnerability_ids` is a list whose entries are stored one per row, each with its own width."""
    valid = {
        "item": "i", "target": "t", "check_id": "c",
        "title": "t", "severity": "High", "description": "d",
    }

    assert aist_export_mod.validate_generic_finding({**valid, "vulnerability_ids": ["CVE-2026-0001"]}) == []

    errors = aist_export_mod.validate_generic_finding(
        {**valid, "vulnerability_ids": ["CVE-2026-" + "0" * 60]}
    )

    assert [error.code for error in errors] == ["INVALID_FIELD_VALUE"]


def test_a_score_that_is_no_number_is_left_out_under_a_code_the_contract_names():
    errors = aist_export_mod.validate_generic_finding({
        "item": "i", "target": "t", "check_id": "c", "title": "t", "severity": "High", "description": "d",
        "cvssv3_score": float("nan"),
    })

    assert [error.code for error in errors] == ["INVALID_FIELD_VALUE"]


def test_a_finding_naming_no_cwe_publishes_no_cwe_rather_than_cwe_zero(isolated_dast):
    """A finding may classify by CVE instead, and `cwe: 0` would assert CWE-0 rather than "none"."""
    from dastlib.domain import aist_envelope as aist_envelope_mod

    classified_by_cve = finding_models_mod.CuratedFinding.model_validate(
        {"title": "t", "summary": "s", "vulnerability_ids": ["CVE-2026-0001"]}
    )
    classified_by_cwe = finding_models_mod.CuratedFinding.model_validate({"title": "t", "cwe": 79})

    assert "cwe" not in aist_envelope_mod.project(classified_by_cve)
    assert aist_envelope_mod.project(classified_by_cwe)["cwe"] == 79


def test_a_measured_score_of_zero_is_published_while_a_blank_one_is_not(isolated_dast):
    """`cvssv3_score` is a measurement, so its zero travels; the field declares no omit-when-blank."""
    from dastlib.domain import aist_envelope as aist_envelope_mod

    scored = finding_models_mod.CuratedFinding.model_validate({"severity": {"label": "Info", "score": 0}})
    unscored = finding_models_mod.CuratedFinding.model_validate({"severity": {"label": "Info"}})

    assert aist_envelope_mod.project(scored)["cvssv3_score"] == 0
    assert "cvssv3_score" not in aist_envelope_mod.project(unscored)


def test_a_confirmed_findings_vector_and_score_reach_the_envelope(isolated_dast):
    """Both come from the `severity` sub-model, so the projection has to walk into it."""
    from dastlib.domain import aist_envelope as aist_envelope_mod

    projected = aist_envelope_mod.project(
        finding_models_mod.CuratedFinding.model_validate(
            {"severity": {"label": "High", "score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L"}}
        )
    )

    assert projected["cvssv3"] == "CVSS:3.1/AV:N/AC:L"
    assert projected["cvssv3_score"] == 8.1
    assert projected["severity"] == "High"


def test_a_declaration_naming_an_envelope_field_the_model_lacks_is_refused(isolated_dast):
    """The direction a NEW field breaks: declared and projected, then lost at export as an undeclared key.

    The refusal runs at import over the real declarations, so what this exercises is the refusal itself
    against a declaration that should trip it — the set comparison alone passes whether or not it raises.
    """
    import pytest as pytest_mod

    aist_models_mod.refuse_fields_the_envelope_cannot_carry(aist_models_mod.PUBLISHED_ENVELOPE_FIELDS)

    with pytest_mod.raises(TypeError, match="not_a_column"):
        aist_models_mod.refuse_fields_the_envelope_cannot_carry(
            aist_models_mod.PUBLISHED_ENVELOPE_FIELDS | {"not_a_column"}
        )


def test_a_published_declaration_on_a_model_valued_field_is_refused_rather_than_dropped(isolated_dast):
    """Silently ignoring one would be the drop this whole declaration exists to make impossible."""
    import pytest as pytest_mod
    from dastlib.domain import aist_envelope as aist_envelope_mod, domain_base as domain_base_mod

    class Inner(domain_base_mod.ArtifactModel):
        value: domain_base_mod.Text = ""

    class Outer(domain_base_mod.ArtifactModel):
        inner: aist_envelope_mod.published(Inner, name="title") = None

    with pytest_mod.raises(TypeError, match="publishes a model"):
        aist_envelope_mod.project(Outer.model_validate({"inner": {"value": "x"}}))


def test_a_finding_missing_a_required_field_is_refused_by_name_not_by_a_validator_dump(isolated_dast):
    """The diagnosis an operator reads names the field, and carries none of the finding with it.

    A projection that omits a required key raises instead, and pydantic's message embeds the whole
    projected payload — assembled before the redactor runs.
    """
    class _Verdict:
        item, target, check_id = "an item", "api.example.test", "CHECK-1"

    projected = aist_export_mod.curated_finding_to_generic(
        finding_models_mod.CuratedFinding.model_validate({"summary": "what the defect is"}),
        _Verdict(),
    ).model_dump(by_alias=True, exclude_unset=True)

    errors = aist_export_mod.validate_generic_finding(projected)

    assert "missing required field(s): ['severity', 'title']" in errors
    assert not any("what the defect is" in error for error in errors), "the diagnosis quotes no content"


@pytest.fixture
def two_repository_run(isolated_dast):
    """The directory of a run whose four confirmed findings span two of its target's three repositories."""
    isolated_dast.run("init")
    run_dir = isolated_dast.history_dir / "runs" / "run-two-repos"
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "plan").mkdir(parents=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({
            "target_name": "toy-catalog",
            "product_family": "acme-cloud",
            # `docs` is declared and resolved but carries no finding this run: it must reach the wire
            # as no section at all, not as an empty one.
            "repository_keys": ["core", "portal", "docs"],
        }),
        encoding="utf-8",
    )
    (run_dir / "snapshot" / "source-heads.json").write_text(
        json.dumps({"core": "a" * 40, "portal": "b" * 40, "docs": "c" * 40}), encoding="utf-8"
    )

    rows = {
        "SRC-STORE": ("core", "Toy store discloses another user's bookmark"),
        "SRC-UI": ("portal", "Toy preview omits HTML escaping"),
        "LABEL": ("", "Label reader omits an ownership comparison"),
    }
    write_check_plan(run_dir, [
        {"id": check_id, "origin": "test-floor", "item": item, "target": "test1.example.test",
         **({"repository": repository} if repository else {})}
        for check_id, (repository, item) in rows.items()
    ])
    # A follow-up an agent proposed, registered as ledger work rather than a plan row, naming its repository.
    follow_up = ("agent-follow-up", "portal", "Toy preview trusts a client-supplied owner")
    completed_check_job(
        run_dir.parent, "run-two-repos", check_id=follow_up[0], asset="test1.example.test", item=follow_up[2],
        skill="source-review", origin="agent", repository=follow_up[1],
    )
    verdicts = {**rows, follow_up[0]: follow_up[1:]}
    (run_dir / "check_results.json").write_text(
        json.dumps([
            {"status": "vuln", "reasoning": "confirmed", "check_id": check_id, "item": item,
             "target": "test1.example.test"}
            for check_id, (_repository, item) in verdicts.items()
        ]),
        encoding="utf-8",
    )
    for _check_id, (_repository, item) in verdicts.items():
        _write_curated_report(
            isolated_dast, "acme-cloud", "run-two-repos", item, asset="test1.example.test",
            payload={
                "target": "toy-catalog",
                "title": item,
                "severity": {"label": "High", "score": 8.1},
                "summary": "A caller reaches what the feature's own gate is meant to hold.",
                "cwe": 639,
                "endpoints": [{"protocol": "https", "host": "test1.example.test", "path": "toy/bookmarks/red"}],
            },
        )

    return run_dir


def _exported_envelope(isolated_dast, run_dir):
    isolated_dast.run("export-findings", run_dir.name, "--format", "generic-aist")
    return json.loads((run_dir / "generic-aist-report.json").read_text(encoding="utf-8"))


def test_a_two_repository_target_publishes_one_section_per_repository(isolated_dast, two_repository_run):
    """The consuming platform files each section against its own project.

    A flat list for a target spanning two repositories lands every finding in one of them, and the
    repository is never a field of the finding, so the section is the only place the split can live.
    """
    envelope = _exported_envelope(isolated_dast, two_repository_run)

    assert "findings" not in envelope
    assert [section["repository"] for section in envelope["results"]] == ["core", "portal"]
    assert [section["version"] for section in envelope["results"]] == ["core@" + "a" * 12, "portal@" + "b" * 12]
    titles = {
        section["repository"]: sorted(finding["title"] for finding in section["findings"])
        for section in envelope["results"]
    }
    # The row naming no repository is published under the first declared key, not dropped and not
    # given a section of its own.
    assert titles["core"] == [
        "Label reader omits an ownership comparison", "Toy store discloses another user's bookmark",
    ]
    # The agent's follow-up is published under the repository it named, through the same resolver.
    assert titles["portal"] == ["Toy preview omits HTML escaping", "Toy preview trusts a client-supplied owner"]
    assert all("repository" not in finding for section in envelope["results"] for finding in section["findings"])
    assert aist_export_mod.validate_report(envelope).valid


def test_a_sectioned_report_is_audited_and_admitted_for_delivery(isolated_dast, two_repository_run):
    """Reading `findings` off a sectioned report answers "no findings" for a run that found four, so the audit
    and the gateway's delivery gate are driven with that shape."""
    from dastlib.findings import audit_runtime as audit_runtime_mod
    from dastlib.gateway import finalization_service

    run_dir = two_repository_run
    envelope = _exported_envelope(isolated_dast, run_dir)

    applies, ok, reason = audit_runtime_mod._validate_aist_envelope(envelope)
    assert (applies, ok, reason) == (True, True, ""), reason
    assert len(aist_export_mod.envelope_findings(envelope)) == 4

    runtime = types.SimpleNamespace(layout=types.SimpleNamespace(runs_dir=str(run_dir.parent)))
    (run_dir / "run-state.json").write_text(json.dumps({"audit_done": True}), encoding="utf-8")
    finished = aist_export_mod.with_terminal_metadata(
        envelope, delivery_quality="complete", audit_state="complete", findings_complete=True, operator_summary={})
    (run_dir / "generic-aist-report.json").write_text(json.dumps(finished), encoding="utf-8")
    admitted = finalization_service.read_report(
        runtime, "run-two-repos", terminal_status=DastRunState.SUCCEEDED.value, source_verified=True)
    assert [section["repository"] for section in admitted["results"]] == ["core", "portal"]


def test_a_run_settles_on_the_worse_of_its_status_and_the_quality_its_envelope_recorded():
    """A lost section split is not recomputed away by a status that never saw it."""
    from dastlib.workflow import finalization as finalization_mod

    assert finalization_mod.RunFinalizer._quality("succeeded", "degraded") == "degraded"
    assert finalization_mod.RunFinalizer._quality("succeeded", "") == "complete"
    assert finalization_mod.RunFinalizer._quality("failed", "degraded") == "partial"
    # The degraded status asserts a degraded delivery. Stated here because this one mapping is
    # otherwise invisible: the same call writes BOTH the stored outcome and the envelope's copy, so a
    # wrong answer makes the two agree with each other and the gateway's disagreement check — the only
    # other thing that reads them together — cannot see it.
    assert finalization_mod.RunFinalizer._quality("completed_with_degradation", "") == "degraded"
    assert finalization_mod.RunFinalizer._quality("completed_with_degradation", "partial") == "partial"


def test_a_repository_with_an_unread_revision_costs_the_split_and_not_the_findings(isolated_dast, two_repository_run):
    """A revisionless section makes the platform refuse the whole report, so the run delivers the flat list and
    records that it degraded."""
    run_dir = two_repository_run
    (run_dir / "snapshot" / "source-heads.json").write_text(
        json.dumps({"core": "a" * 40, "portal": "", "docs": "c" * 40}), encoding="utf-8"
    )
    degraded = _exported_envelope(isolated_dast, run_dir)
    assert "results" not in degraded
    assert len(degraded["findings"]) == 4
    assert degraded["dast_run_metadata"]["delivery_quality"] == "degraded"
    assert aist_export_mod.validate_report(degraded).valid

    # A quality outside the closed set is refused on the way out.
    contradicted = {**degraded, "dast_run_metadata": {
        **degraded["dast_run_metadata"], "delivery_quality": "finished", "audit_state": "skipped"}}
    refusal = aist_export_mod.validate_report(contradicted)
    assert not refusal.valid


def test_the_envelope_states_the_window_the_scan_actually_ran_in(isolated_dast):
    """`scan_started` and `scan_finished` are published fields of the integrator's envelope — what a
    reader sorts runs by and reports the engagement window as. They are derived from the run's command
    trail, so a derivation that answers `None`, or picks up a row that states no time, delivers a wrong
    window silently: nothing downstream refuses an envelope whose window is absent.

    The trail ends with a row carrying no stamp, which is the shape that settles both halves — the last
    boundary must be the last row that states a time, not the last row written.
    """
    run_dir = isolated_dast.history_dir / "runs" / "run-window"
    run_dir.mkdir(parents=True)
    runs_dir = str(run_dir.parent)
    stamps = ("2026-08-20T10:00:00Z", "2026-08-20T10:07:30Z")
    rows = [
        {"seq": 1, "ts": stamps[0], "tool": "Bash", "command": "curl -ks https://probe.example.test/"},
        {"seq": 2, "ts": stamps[1], "tool": "Bash", "command": "id"},
        {"seq": 3, "tool": "Bash", "command": "a row the writer left unstamped"},
    ]
    (run_dir / "activity.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    metadata = aist_export_mod.compute_run_metadata("run-window", runs_dir=runs_dir)

    assert (metadata.scan_started, metadata.scan_finished) == stamps


def test_what_would_refuse_the_whole_report_is_refused_per_finding_instead(isolated_dast):
    """Two values the consuming platform stores in no column, each costing every finding in the run.

    A NUL is refused in unbounded TEXT columns too, and a section with no revision for its repository
    is refused whatever its findings say — so both are caught here rather than at import.
    """
    valid = {
        "title": "t", "severity": "High", "description": "d",
        "item": "exact finding item", "target": "api.example.test", "check_id": "AUTH-1",
    }
    assert aist_export_mod.validate_generic_finding(valid) == []

    # The list-valued fields are where a raw response byte actually lands, and they are flattened into
    # published strings only after this runs — a check over top-level values alone passes them.
    for field in (
        {"description": "d\x00d"},
        {"impact": ["fine", "bad\x00bullet"]},
        {"steps_to_reproduce": [{"action": "replay", "request": "GET /x\x00"}]},
        {"references": ["CWE-639\x00"]},
    ):
        errors = aist_export_mod.validate_generic_finding({**valid, **field})
        assert [error.code for error in errors] == ["CURATED_REPORT_INVALID"], field

    sectioned = {
        "name": "DAST",
        "type": "DAST Autonomous Scan",
        "results": [{"repository": "portal", "findings": []}],
        "dast_run_metadata": {"run_id": "run-x", "target": "toy-catalog", "source_commits": {"core": "a" * 40}},
    }
    assert not aist_export_mod.validate_report(sectioned).valid

    sectioned["dast_run_metadata"]["source_commits"]["portal"] = "b" * 40
    assert aist_export_mod.validate_report(sectioned).valid


def test_no_contract_hands_the_agent_cli_a_schema_its_strict_validator_objects_to():
    """The agent CLI validates `--json-schema` in strict mode, which judges two things.

    An unknown keyword refuses the launch outright, and a keyword applied where nothing gives it a type
    to bound is objected to. Asserted on the schema each contract actually hands out, walked whole,
    because `published()` reaches it both from a finding's own fields and, through `$defs`, from the
    part models it holds. The widths a free-text field must still advertise are read from the markers
    the authoring gate enforces, so a width that stops reaching the schema fails rather than passes.
    """
    from dastlib.domain import aist_envelope as envelope_mod, finding_models as finding_models_mod
    from dastlib.domain.workflow_models import LaunchMode
    from dastlib.workflow import agent_contracts as agent_contracts_mod

    def mappings(node, path="#"):
        """Every mapping at every depth, so a `$defs` entry is reached with the path that names it."""
        if isinstance(node, dict):
            yield path, node
            for key, child in node.items():
                yield from mappings(child, f"{path}/{key}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                yield from mappings(child, f"{path}/{index}")

    def holder_of(path):
        """The `$defs` entry a property belongs to, because two part models may name one field."""
        return path.rsplit("/$defs/", 1)[-1].split("/")[0] if "/$defs/" in path else ""

    enforced = {}
    for model in (finding_models_mod.CuratedFinding, finding_models_mod.InconclusiveFinding):
        for authored, mark in envelope_mod.declarations(model):
            if mark.max_chars is None:
                continue
            part, _, field = authored.rpartition(".")
            holder = model.model_fields[part].annotation if part else model
            enforced[(holder.__name__, field)] = mark.max_chars
    assert enforced, "no field declares a width, so this proves nothing about the ones that do"

    advertised = set()
    for name, contract in agent_contracts_mod.AGENT_CONTRACTS.items():
        for mode in LaunchMode:
            for path, node in mappings(contract.result_schema(mode)):
                vendor = sorted(key for key in node if key.startswith("x-"))
                assert not vendor, f"{name} under {mode} hands the CLI {vendor} at {path}"
                if "maxLength" in node:
                    assert node.get("type") == "string", (
                        f"{name} under {mode} bounds no string at {path}: {sorted(node)}"
                    )
                for field, declared in node.get("properties", {}).items():
                    owned = (holder_of(path), field)
                    if owned in enforced and declared.get("type") == "string":
                        assert declared.get("maxLength") == enforced[owned], (
                            f"{name} under {mode} advertises {declared.get('maxLength')} for "
                            f"{path}/{field}, which the platform stores in {enforced[owned]} characters"
                        )
                        advertised.add(owned)

    # A free-text field tells the agent the column it must fit; only a closed vocabulary may go without,
    # and these two are the vocabularies — severity on a settled finding and on an inconclusive one.
    assert advertised == {
        owned for owned in enforced
        if owned not in {("FindingSeverity", "label"), ("InconclusiveFinding", "severity_estimate")}
    }
