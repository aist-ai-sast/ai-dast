import json
import pathlib
from argparse import Namespace

import pytest
from dastlib import run_folder
from dastlib.findings import audit_runtime as audit_runtime_mod

from tests.conftest import register_plan_rows, write_check_plan


def test_set_recon_keeps_phase_zero_research_distinct_and_refuses_an_empty_claim(
        isolated_dast, tmp_path):
    run_id = "recon-run"
    (isolated_dast.history_dir / "runs" / run_id).mkdir(parents=True)
    empty = tmp_path / "empty-recon.json"
    empty.write_text(json.dumps({"target": "api.example.test"}), encoding="utf-8")

    with pytest.raises(ValueError, match="empty file is not research"):
        isolated_dast.load_command("set-recon")(Namespace(run_id=run_id, file=str(empty)))

    result = tmp_path / "recon.json"
    result.write_text(json.dumps({
        "target": "api.example.test",
        "summary": "Historical admin surface remains reachable",
        "observations": [{
            "surface": "/retired/admin",
            "kind": "historical-url",
            "detail": "responds with an authentication challenge",
            "evidence": ["evidence/auto/phase0-admin.txt"],
        }],
        "next_hypotheses": ["check whether current user roles can reach the retired route"],
    }), encoding="utf-8")

    isolated_dast.load_command("set-recon")(Namespace(run_id=run_id, file=str(result)))

    stored = isolated_dast.read_json(
        isolated_dast.history_dir / "runs" / run_id / "artifacts" / "recon.json")
    assert stored["target"] == "api.example.test"
    assert stored["observations"][0]["item"] == "/retired/admin"
    assert not (
        isolated_dast.history_dir / "runs" / run_id / "artifacts" / "discovery.json"
    ).exists()


def test_cmd_check_replaces_floor_and_extra_records_and_uses_current_run(isolated_dast):
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AUTHN", "AGENT-novel", "NET-prodstand-tls")
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")

    isolated_dast.load_command("check")(
        Namespace(
            run_id=run_id,
            target="prodstand",
            item="AUTHN",
            status="safe",
            hypothesis="initial hypothesis",
            reasoning="initial reasoning",
            evidence_seqs="1,2",
            evidence_files="", severity=None,
            check_id="AUTHN",
        )
    )
    isolated_dast.load_command("check")(
        Namespace(
            run_id="",
            target="prodstand",
            item="AUTHN",
            status="vuln",
            hypothesis="updated hypothesis",
            reasoning="updated reasoning",
            evidence_seqs="3",
            evidence_files="", severity=None,
            check_id="AUTHN",
        )
    )
    isolated_dast.load_command("check")(
        Namespace(
            run_id=run_id,
            target="prodstand",
            item="novel chain",
            status="safe",
            hypothesis="novel hypothesis",
            reasoning="novel reasoning",
            evidence_seqs="4",
            evidence_files="", severity=None,
            check_id="AGENT-novel",
        )
    )
    isolated_dast.load_command("check")(
        Namespace(
            run_id=run_id,
            target="prodstand",
            item="novel chain",
            status="inconclusive",
            hypothesis="novel hypothesis 2",
            reasoning="novel reasoning 2",
            evidence_seqs="5",
            evidence_files="", severity=None,
            check_id="AGENT-novel",
        )
    )

    # A newly identified verdict on the same target but a DIFFERENT item must not supersede the untagged row:
    # matching on target alone would delete an unrelated novel finding from the artifact the audit counts.
    isolated_dast.load_command("check")(
        Namespace(
            run_id=run_id,
            target="prodstand",
            item="TLS renegotiation",
            status="safe",
            hypothesis="tls hypothesis",
            reasoning="tls reasoning",
            evidence_seqs="6",
            evidence_files="", severity=None,
            check_id="NET-prodstand-tls",
        )
    )

    rows = isolated_dast.read_json(run_dir / "check_results.json")

    assert len(rows) == 3, f"a check_id on a different item superseded an unrelated row: {rows}"
    floor_row = next(row for row in rows if row["check_id"] == "AUTHN")
    extra_row = next(row for row in rows if row["check_id"] == "AGENT-novel")
    # The whole row, not three of its keys. `_check_result_record` names its keyword arguments, and a model
    # accepts a mis-keyed one where the dataclass refused it — so `reasoning=args.hypothesis` would leave one field
    # blank, write a stray key, and pass every per-key assertion that does not name it.
    assert floor_row.pop("publication")["revision"] == 2
    assert floor_row.pop("finding_key").startswith("dast-finding-")
    assert floor_row.pop("verdict_id")
    assert floor_row == {
        "target": "prodstand",
        "item": "AUTHN",
        "status": "vuln",
        "hypothesis": "updated hypothesis",
        "reasoning": "updated reasoning",
        "evidence_seqs": "3",
        "evidence_files": "",
        "severity": None,
        "check_id": "AUTHN",
        "asset": "",
    }
    assert extra_row.pop("publication")["revision"] == 2
    assert extra_row.pop("finding_key").startswith("dast-finding-")
    assert extra_row.pop("verdict_id")
    assert extra_row == {
        "target": "prodstand",
        "item": "novel chain",
        "status": "inconclusive",
        "hypothesis": "novel hypothesis 2",
        "reasoning": "novel reasoning 2",
        "evidence_seqs": "5",
        "evidence_files": "",
        "severity": None,
        "check_id": "AGENT-novel",
        "asset": "",
    }


def test_cmd_set_decision_and_analysis_write_expected_json(isolated_dast):
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    analysis_input = isolated_dast.root / "analysis.json"
    analysis_input.write_text(
        json.dumps(
            {
                "summary": "Suspicious auth drift",
                "security_relevant": [
                    {"area": "auth.py", "change": "new bypass branch", "risk": "high", "why": "touches guard"}
                ],
                "prioritized_checks": [
                    {"asset": "prodstand", "skill": "authn", "scope": "login gate", "rationale": "validate bypass"}
                ],
                # Written explicitly and empty — the one shape `exclude_unset` cannot reach, and the only one
                # where the field's omit-when-blank declaration decides the artifact's shape.
                "changed_endpoints": [],
            }
        ),
        encoding="utf-8",
    )

    isolated_dast.load_command("set-decision")(
        Namespace(
            run_id=run_id,
            item="Broken auth chain",
            target="prodstand",
            verdict="vuln",
            summary="decision summary",
            conclusion="decision conclusion",
            flow="12:initial proof|abc:manual correlation",
        )
    )
    isolated_dast.load_command("set-analysis")(Namespace(run_id=run_id, file=str(analysis_input)))

    decisions = isolated_dast.read_json(run_dir / "decisions.json")
    change_analysis = isolated_dast.read_json(run_dir / "change-analysis.json")

    assert set(decisions) == {"prodstand|Broken auth chain"}
    trace = decisions["prodstand|Broken auth chain"]
    # The whole key set, not three of its keys: `cmd_set_decision` names `ruled_out` on every call, so a
    # trace that keeps it blank puts `"ruled_out": ""` into every `decisions.json` this engine
    # records — and asserting individual keys cannot see a key that should not be there.
    assert set(trace) == {"verdict", "summary", "flow", "conclusion", "origin"}
    assert trace["verdict"] == "vuln"
    assert trace["origin"] == "authored"
    assert trace["flow"][0] == {"seq": 12, "why": "initial proof"}
    assert trace["flow"][1] == {"seq": "abc", "why": "manual correlation"}
    assert change_analysis["summary"] == "Suspicious auth drift"
    assert change_analysis["security_relevant"][0]["risk"] == "high"
    assert change_analysis["prioritized_checks"][0]["skill"] == "authn"
    assert "changed_endpoints" not in change_analysis, (
        "an analysis naming no changed endpoint gained a key it did not have"
    )


def test_an_observation_is_kept_whether_or_not_a_flow_step_claims_its_seq(isolated_dast):
    """A measurement is evidence on its own, and `--observed` is keyed on the same seq `--flow` is.

    What a trace loses here it loses silently — the success line counts steps, so a dropped observation
    reads as normal output — and the anchors are what a triager follows back to the activity log.
    """
    run_id = "fixture-run"
    (isolated_dast.history_dir / "runs" / run_id).mkdir(parents=True, exist_ok=True)

    isolated_dast.load_command("set-decision")(Namespace(
        run_id=run_id, item="Cross-tenant read", target="prodstand", verdict="vuln",
        summary="s", conclusion="c",
        flow="7:read another sample user's bookmark",
        observed="7=HTTP 200 label=demo|8=HTTP 403 after owner check",
    ))

    trace = isolated_dast.read_json(
        isolated_dast.history_dir / "runs" / run_id / "decisions.json")["prodstand|Cross-tenant read"]
    assert trace["flow"] == [
        {"seq": 7, "why": "read another sample user's bookmark", "observed": "HTTP 200 label=demo"},
        {"seq": 8, "why": "", "observed": "HTTP 403 after owner check"},
    ]


def test_check_with_check_id_auto_marks_matching_plan_row_done(isolated_dast):
    """Recording a verdict for --check-id X auto-advances plan row X to done — no paired
    plan-mark call needed. A check_id with no matching row (e.g. a novel extra) is a no-op."""
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")
    plan_dir = run_dir / "plan"
    plan_dir.mkdir(parents=True, exist_ok=True)
    write_check_plan(
        plan_dir.parent,
        [{"id": "AUTHZ-cross-tenant", "check_id": "AUTHZ-cross-tenant",
          "status": "running", "origin": "required"}],
        explore=[{"id": "XPL-race-condition", "check_id": "XPL-race-condition",
                  "status": "pending", "origin": "exploration"}],
    )

    isolated_dast.load_command("check")(
        Namespace(
            run_id=run_id,
            target="prodstand",
            item="AUTHZ-cross-tenant: cross-tenant read",
            status="safe",
            hypothesis="",
            reasoning="",
            evidence_seqs="",
            evidence_files="", severity=None,
            check_id="AUTHZ-cross-tenant",
        )
    )
    plan = json.loads((plan_dir / "check-plan.json").read_text(encoding="utf-8"))
    assert plan["floor"][0]["status"] == "done"
    assert plan["explore"][0]["status"] == "pending"  # untouched — different check_id


def test_check_identity_allows_a_human_label_but_rejects_an_unassigned_asset(isolated_dast):
    """Registration proves the exact work owned by the ID; it is not a licence to publish any verdict."""
    run_id = "owned-agent-check"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "plan").mkdir(parents=True)
    write_check_plan(run_dir)
    (run_dir / "work").mkdir()
    (run_dir / "work" / "jobs.json").write_text(json.dumps({
        "run_id": run_id,
        "jobs": [{
            "job_id": "agent-owned-check",
            "origin": "agent",
            "purpose": "check",
            "inputs": ["Forged role header reaches an admin action"],
            "scope": ["api.example.test"],
            "skill": "trusted-headers",
            "required_outputs": ["verdicts:inputs"],
        }],
    }), encoding="utf-8")

    def record(item, target):
        return isolated_dast.load_command("check")(Namespace(
            run_id=run_id,
            target=target,
            item=item,
            status="safe",
            hypothesis="",
            reasoning="rejected the forged header",
            evidence_seqs="",
            evidence_files="", severity=None,
            check_id="agent-owned-check",
        ))

    assert record("Forged role header reaches an admin action", "admin.example.test") == 3
    assert not (run_dir / "check_results.json").exists()
    assert record("Different finding", "api.example.test") is None
    [first] = isolated_dast.read_json(run_dir / "check_results.json")
    assert record("Forged role header reaches an admin action", "api.example.test") is None
    [renamed] = isolated_dast.read_json(run_dir / "check_results.json")
    assert first["verdict_id"] == renamed["verdict_id"]
    assert renamed["publication"]["revision"] == 2


def test_prodval_accepts_only_the_armed_controlled_write_production_asset(isolated_dast):
    run_id = "owned-prod-validation"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    item = "Forged role header reaches an admin action"
    register_plan_rows(run_dir, "AUTHZ", item=item, target="https://qa.example.test")
    (run_dir / "snapshot").mkdir()
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps({
            "name": "t",
            "environments": {
                "prod": {"addresses": {"app": "https://prod.example.test"}, "rules": "controlled-write"},
            },
            "assets": [{"id": "app", "required_checks": [{"id": "AUTHZ", "skill": "idor"}]}],
        }),
        encoding="utf-8",
    )

    def record(asset, *, check_id="PRODVAL-AUTHZ", status="safe"):
        return isolated_dast.load_command("check")(Namespace(
            run_id=run_id,
            target=asset,
            item=item,
            status=status,
            hypothesis="",
            reasoning="the forged header was tried",
            evidence_seqs="",
            evidence_files="evidence/re-test.txt", severity=None,
            check_id=check_id,
        ))

    def recorded():
        return [(row["check_id"], row["target"]) for row in isolated_dast.read_json(run_dir / "check_results.json")]

    assert record("https://qa.example.test", check_id="AUTHZ", status="vuln") is None
    assert record("https://qa.example.test") == 3
    assert recorded() == [("AUTHZ", "https://qa.example.test")]
    assert record("https://prod.example.test") is None
    assert recorded() == [("AUTHZ", "https://qa.example.test"), ("PRODVAL-AUTHZ", "https://prod.example.test")]


def test_prodval_rejects_rechecking_a_source_verdict_already_on_production(isolated_dast):
    run_id = "single-prod-validation"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    production_asset = "https://prod.example.test"
    item = "Forged role header reaches an admin action"
    register_plan_rows(run_dir, "AUTHZ", item=item, target=production_asset)
    (run_dir / "snapshot").mkdir()
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps({
            "name": "t",
            "environments": {
                "default_tier": "prod",
                "prod": {"addresses": {"app": production_asset}, "rules": "controlled-write"},
            },
            "assets": [{"id": "app", "required_checks": [{"id": "AUTHZ", "skill": "idor"}]}],
        }),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(
        json.dumps([{
            "target": production_asset,
            "item": item,
            "status": "vuln",
            "check_id": "AUTHZ",
        }]),
        encoding="utf-8",
    )

    result = isolated_dast.load_command("check")(Namespace(
        run_id=run_id,
        target=production_asset,
        item=item,
        status="safe",
        hypothesis="",
        reasoning="source verdict was already recorded on production",
        evidence_seqs="",
        evidence_files="", severity=None,
        check_id="PRODVAL-AUTHZ",
    ))

    assert result == 3
    rows = isolated_dast.read_json(run_dir / "check_results.json")
    assert len(rows) == 1
    assert rows[0]["check_id"] == "AUTHZ"
    assert rows[0]["status"] == "vuln"
    verdict = json.loads(isolated_dast.run(
        "verdict", run_id, "--item", item, "--target", production_asset).stdout)
    assert verdict["prod_status"] == "prod-vulnerable"
    assert "prod_validation" not in verdict


def test_the_verb_a_check_prints_is_what_the_holder_actually_superseded(isolated_dast, capsys):
    """`recorded` and `updated` are read off the rows the holder replaced, not re-derived beside it.

    The verb is the operator's only signal that a second `dast check` overwrote a verdict rather than adding
    one. It used to come from a partition this command computed as the negation of the holder's, so the two
    had to agree for it to be true — one implementation of the identity rule drifting from the other printed
    `recorded` over a verdict it had just replaced (`A146`).
    """
    run_id = "verb-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AUTHN", "AUTHN-recheck", "AGENT-first", "AGENT-second")

    def check(item, check_id, status="safe"):
        capsys.readouterr()
        isolated_dast.load_command("check")(Namespace(
            run_id=run_id, target="prodstand", item=item, status=status,
            hypothesis="", reasoning="", evidence_seqs="", evidence_files="", severity=None, check_id=check_id,
        ))
        return capsys.readouterr().out

    assert "recorded check:" in check("AUTHN floor", "AUTHN")
    assert "updated check:" in check("AUTHN floor", "AUTHN")
    assert "updated check:" not in check("AUTHN floor", "AUTHN-recheck")
    assert "recorded check:" in check("a novel chain", "AGENT-first")
    assert "updated check:" in check("a novel chain", "AGENT-first", status="vuln")
    assert "updated check:" not in check("a novel chain", "AGENT-second", status="safe")

    rows = isolated_dast.read_json(isolated_dast.history_dir / "runs" / run_id / "check_results.json")
    assert len(rows) == 4, f"the verbs and the rows disagree about what was replaced: {rows}"

def test_a_complete_empty_tracker_snapshot_is_a_successful_dedup_input(isolated_dast, capsys):
    """Zero matching Jira issues is a result, unlike a missing or failed mechanical collection."""
    runtime = isolated_dast.load_runtime()
    run_id = "known-issues-run"
    artifact = isolated_dast.history_dir / "runs" / run_id / "artifacts" / "jira-known-issues.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(json.dumps({"status": "complete", "issues": []}), encoding="utf-8")
    audit_runtime_mod._print_known_issues_warning(runtime.layout.runs_dir, run_id, "prodstand", 1)
    assert "KNOWN-ISSUES OK [prodstand]: 0 tracker issue(s)" in capsys.readouterr().out


SECRET = "s3cret-live-password"
REDACTION_MARK = "«redacted:account.password»"


def _with_credential_store(isolated_dast, monkeypatch):
    """Point the run at a credentials store holding one known secret, the way a real installation does.

    Without this the redactor's `secrets` is None, `redact` returns its input, and a case asserting the
    secret is absent passes with the redaction deleted — which is what made three of the four writers'
    coverage vacuous.
    """
    creds = isolated_dast.root / "creds.json"
    creds.write_text(json.dumps({"account": {"password": SECRET}}), encoding="utf-8")
    org = isolated_dast.root / "org.yaml"
    org.write_text(f"creds_path: {creds}\n", encoding="utf-8")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org))


def _json_body(path):
    """The artifact re-serialised without `ensure_ascii`, so the redaction marker is comparable.

    `_write_json_file` escapes it on disk, and a substring search for `«…»` reports absent while it is
    there.
    """
    return json.dumps(json.loads(path.read_text(encoding="utf-8")), ensure_ascii=False)


def _curated_finding_payload():
    return {
        "target": "prodstand",
        "title": "Cross-tenant read",
        "asset": "qa.example",
        "severity": {"label": "High", "score": 8.1},
        "summary": f"Authenticated with {SECRET} and read another tenant's record.",
        "impact": ["Any tenant can read any other tenant's record."],
        "steps": [{
            "action": "authenticate",
            "request": f"curl -u admin:{SECRET} https://qa.example/api/orders/2",
            "meaning": "200",
            "from_seqs": [1],
        }],
        "evidence": [{"label": "response", "snippet": f"session=1; password={SECRET}"}],
        "cwe": 639,
        "endpoints": [{"protocol": "https", "host": "qa.example", "path": "api/orders/{id}"}],
        "source_item": "Cross-tenant read",
    }


def _inconclusive_finding_payload():
    return {
        "target": "prodstand",
        "title": "Possible cross-tenant read",
        "asset": "qa.example",
        "confidence": "medium",
        "severity_estimate": "High",
        "summary": f"The handler authenticates with {SECRET} before the tenant check.",
        "business_impact": ["Cross-tenant exposure if reachable."],
        "citations": [{"file": "orders.py", "line": "42", "snippet": f"auth('{SECRET}')", "why": "the call"}],
        "cwe": 639,
        "endpoints": [{"protocol": "https", "host": "qa.example", "path": "api/orders/{id}"}],
        "source_item": "Possible cross-tenant read",
    }


def test_every_agent_written_artifact_this_layer_writes_is_redacted_before_it_lands(
    isolated_dast, monkeypatch
):
    """All four writers, not one representative — the claim is a set and it is checked per member.

    `R8` puts the seam at capture time because everything downstream reads what was written: these files
    are copied into the report tree, zipped into the run archive, indexed into the database and rescanned
    onto the triage board, so a scrub applied later can only reach copies it knows about. Each of the four
    is asserted separately, because a check of this shape reads as protection whichever member is reverted
    (`CR7`), and `A139`'s own record is that enumerating these writers has failed twice.
    """
    isolated_dast.run("init")
    _with_credential_store(isolated_dast, monkeypatch)
    run_id = "redaction-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AUTHN")

    # 1. check_results.json — hypothesis and reasoning are where a check-runner pastes the response.
    isolated_dast.load_command("check")(Namespace(
        run_id=run_id, target="prodstand", item="Header trust", status="safe",
        hypothesis=f"authenticated as admin:{SECRET}", reasoning=f"server echoed {SECRET}",
        evidence_seqs="", evidence_files="", severity=None, check_id="AUTHN",
    ))
    verdicts = _json_body(isolated_dast.history_dir / "runs" / run_id / "check_results.json")
    assert SECRET not in verdicts, "cmd_check wrote the credential into check_results.json"
    assert REDACTION_MARK in verdicts

    # 2. decisions.json — `observed` is where the target's own answer is pasted.
    isolated_dast.load_command("set-decision")(Namespace(
        run_id=run_id, target="prodstand", item="Header trust", verdict="safe",
        summary=f"logged in with {SECRET}", conclusion=f"rejected {SECRET}",
        flow=f"1:sent {SECRET}", observed=f"1=echoed {SECRET}", origin="",
        ruled_out=f"not {SECRET}",
    ))
    traces = _json_body(isolated_dast.history_dir / "runs" / run_id / "decisions.json")
    assert SECRET not in traces, "cmd_set_decision wrote the credential into decisions.json"
    assert REDACTION_MARK in traces

    # 3 and 4. Both finding writers, whose sidecar AND rendered report reach the report tree.
    curated = isolated_dast.root / "curated.json"
    curated.write_text(json.dumps(_curated_finding_payload()), encoding="utf-8")
    isolated_dast.load_command("set-finding")(Namespace(run_id=run_id, file=str(curated)))

    inconclusive = isolated_dast.root / "inconclusive.json"
    inconclusive.write_text(json.dumps(_inconclusive_finding_payload()), encoding="utf-8")
    isolated_dast.load_command("set-inconclusive-finding")(Namespace(run_id=run_id, file=str(inconclusive)))

    # 5. change-analysis.json — the change analyst quotes the diff window it reads, and `reporting` loads
    # this file into the published run report.
    analysis = isolated_dast.root / "analysis.json"
    analysis.write_text(json.dumps({
        "summary": f"the handler ships {SECRET} in a header",
        "security_relevant": [{"change": f"added auth('{SECRET}')", "risk": "high", "why": f"uses {SECRET}"}],
        "prioritized_checks": [{"id": "AUTHN", "skill": "checks:auth", "scope": "/api",
                                "rationale": f"reachable with {SECRET}"}],
    }), encoding="utf-8")
    isolated_dast.load_command("set-analysis")(Namespace(run_id=run_id, file=str(analysis)))
    stored_analysis = _json_body(
        isolated_dast.history_dir / "runs" / run_id / "change-analysis.json"
    )
    assert SECRET not in stored_analysis, "cmd_set_analysis wrote the credential into change-analysis.json"
    assert REDACTION_MARK in stored_analysis

    written = sorted(isolated_dast.reports_dir.glob(f"*/{run_id}_*"))
    assert len(written) >= 4, f"the two finding writers produced {[p.name for p in written]}"
    for path in written:
        assert SECRET not in path.read_text(encoding="utf-8"), f"{path.name} carries the live credential"
    for path in [p for p in written if p.suffix == ".json"]:
        assert REDACTION_MARK in _json_body(path), (
            f"{path.name} lost the value without marking it, so a reader cannot tell a scrub happened"
        )


def test_a_writer_says_so_when_the_credential_store_could_not_be_read(isolated_dast, monkeypatch, capsys):
    """The unreadable-store warning is the only visibility that an artifact was written unredacted.

    These artifacts carry no `redaction` field — adding one enters the finding models — so this printed
    line is the whole compensating control, and a control nothing executes is one nobody would notice
    losing.
    """
    isolated_dast.run("init")
    missing = isolated_dast.root / "no-such-org.yaml"
    monkeypatch.setenv("DAST_ORG_CONFIG", str(missing))
    run_id = "unredacted-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AUTHN")

    capsys.readouterr()
    isolated_dast.load_command("check")(Namespace(
        run_id=run_id, target="prodstand", item="Header trust", status="safe",
        hypothesis="h", reasoning="r", evidence_seqs="", evidence_files="", severity=None, check_id="AUTHN",
    ))
    out = capsys.readouterr().out
    assert "the credentials store could not be read" in out, out
    assert "unredacted" in out


def test_two_findings_sharing_related_ids_are_flagged_on_the_board_for_a_human(isolated_dast, capsys):
    """The overlap note reaches BOTH findings' triage rows, which is the only thing this path does.

    It takes three same-signature callables — refresh the board, export it, write it — and a mis-mapping
    among them type-checks and runs: the board is never refreshed, no fid is found, the function returns,
    and a pair of overlapping findings is silently never flagged. The deliberate design decision here is
    that neither side is marked `duplicate` automatically, so the note is the whole outcome.
    """
    isolated_dast.run("init")
    run_id = "overlap-run"
    (isolated_dast.history_dir / "runs" / run_id).mkdir(parents=True, exist_ok=True)

    def write(title, related):
        path = isolated_dast.root / f"{title}.json"
        path.write_text(json.dumps({
            "target": "prodstand", "title": title, "confidence": "medium",
                "severity_estimate": "Medium", "summary": "…",
                "related_finding_ids": related, "cwe": 639, "source_item": title,
                "asset": "api.example.test",
                "endpoints": [{
                    "protocol": "https", "host": "api.example.test", "path": "orders/{id}",
                }],
        }), encoding="utf-8")
        isolated_dast.load_command("set-inconclusive-finding")(Namespace(run_id=run_id, file=str(path)))

    write("First lead", ["SEC-100"])
    capsys.readouterr()
    write("Second lead", ["SEC-100"])
    out = capsys.readouterr().out

    assert "flagged possible overlap for human review" in out, out
    notes = dict(isolated_dast.db_rows("SELECT finding_id,note FROM triage WHERE note!=''"))
    assert len(notes) == 2, f"the note reached {len(notes)} row(s), not both findings: {notes}"
    for note in notes.values():
        assert "possible overlap (shared related_finding_ids)" in note
        assert "confirm before marking duplicate" in note

    # Each of the three callables is pinned by the artifact it alone produces, because they share a
    # signature and a mis-mapping among them type-checks and runs. The board rebuild is what makes a fid
    # exist to attach the note to; the export and the rendered board are what a human actually opens.
    exported = json.loads((isolated_dast.reports_dir / "triage.json").read_text(encoding="utf-8"))
    assert sum(
        1 for row in exported["triage"].values() if "possible overlap" in (row.get("note") or "")
    ) == 2, f"the export does not carry both notes: {exported['triage']}"
    board = (isolated_dast.reports_dir / "triage.html").read_text(encoding="utf-8")
    assert "possible overlap" in board, "the rendered board was never written with the notes"


def test_pool_finding_is_filed_under_the_runs_program_not_the_asset_it_was_found_on(isolated_dast):
    """A pool run's finding names the ASSET; its report still belongs to the run's program.

    The audit requires a finding on a pool scenario to carry the asset in `target` — `link.example.test`,
    not the program. Filing by the asset name reaches no spec, so the finding lands in `misc` while the
    run report, the audit, the export and the board all look for it under the program.
    """
    isolated_dast.run("init")
    run_id = "pool-program-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "snapshot").mkdir(parents=True, exist_ok=True)
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "estate", "product_family": "estate", "tier": "external"}),
        encoding="utf-8",
    )
    register_plan_rows(run_dir, "AUTHN")

    finding = _curated_finding_payload()
    finding["target"] = "link.example.test"
    finding["asset"] = "link.example.test"
    path = isolated_dast.root / "pool-finding.json"
    path.write_text(json.dumps(finding), encoding="utf-8")
    isolated_dast.load_command("set-finding")(Namespace(run_id=run_id, file=str(path)))

    assert sorted(
        p.name for p in isolated_dast.reports_dir.glob(f"estate/{run_id}_*")
    ), "the finding was not filed under the run's program"
    assert not list(isolated_dast.reports_dir.glob(f"misc/{run_id}_*")), \
        "the asset name in `target` still decided the program folder"


def test_a_severity_written_as_prose_is_refused_at_the_write_boundary(isolated_dast, capsys):
    """A grade is one of five words, and the boundary that stores a finding is where that is settled.

    The writer once put a whole sentence in `severity_estimate`. Nothing refused it: the field was free
    text, so the finding was stored and only the Phase-8 export noticed, by which time the writer's
    session could be gone. Refusing here
    hands the author a correction while they can still act on it, and the same rule covers a curated
    finding's `severity.label`, because both shapes answer `authored_grade`.
    """
    isolated_dast.run("init")
    run_id = "grade-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    register_plan_rows(run_dir, "AUTHN")

    def store(kind, payload):
        path = isolated_dast.root / f"{kind}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        capsys.readouterr()
        command = "set-finding" if kind == "curated" else "set-inconclusive-finding"
        status = isolated_dast.load_command(command)(Namespace(run_id=run_id, file=str(path)))
        return status, capsys.readouterr()

    prose = "Medium - unconfirmed as written; a confirmed split would rate High"
    inconclusive = {**_inconclusive_finding_payload(), "severity_estimate": prose}
    status, _output = store("inconclusive", inconclusive)
    assert status == 3, "the finding was stored with a sentence where its grade belongs"
    assert not list(isolated_dast.reports_dir.glob(f"*/{run_id}_*")), \
        "a refused finding still reached the report tree"

    curated = {**_curated_finding_payload(), "severity": {"label": prose, "score": 8.1}}
    status, _output = store("curated", curated)
    assert status == 3, "a curated finding takes prose where its settled severity belongs"

    # What no column of the consuming platform stores is refused here for the same reason.
    status, _output = store("curated", {**_curated_finding_payload(), "summary": "answered \x00"})
    assert status == 3
    assert not list(isolated_dast.reports_dir.glob(f"*/{run_id}_*"))

    # The vocabulary is a vocabulary, not a spelling: the writer's own casing is normalised, not refused.
    corrected = {**_inconclusive_finding_payload(), "severity_estimate": "  medium  "}
    status, _ = store("inconclusive", corrected)
    assert status is None or status == 0, "the corrected grade was refused too"
    stored = json.loads(
        next(isolated_dast.reports_dir.glob(f"*/{run_id}_*.json")).read_text(encoding="utf-8"))
    assert stored["severity_estimate"] == "Medium"


#: A target declaring two stands, one of them controlled-write production — the shape every production
#: question in this file is asked of. Invented here: no test may name a target this product really scans.
PROD_STAND_SPEC = """\
name: prodstand
description: Synthetic backend declaring a controlled-write production stand to publish against.
component_type: api-backend
product_family: prodstand
environments:
  default_tier: test
  test: {rules: full, addresses: {backend: "https://qa.example"}}
  prod: {rules: controlled-write, addresses: {backend: "https://live.example"}}
schema_urls: {}
assets:
  - id: backend
    required_checks:
      - {id: XTENANT, skill: idor, scope: "cross-tenant reads"}
"""


def _run_with_stand(isolated_dast, run_id, *, tier, env_rules, status="vuln", asset="https://live.example"):
    """A run armed against a target that declares a production stand, recorded on `tier`.

    Armed through the product — `snapshot` then `plan-build` — rather than by writing the snapshot
    files: the spec, the resolved target and the plan are what every rule under test reads, and a
    hand-written copy of them is a shape no run produces and keeps matching after the real one changes.
    """
    isolated_dast.add_target("prodstand", PROD_STAND_SPEC)
    run_dir = isolated_dast.arm(run_id, "prodstand", tier=tier, env_rules=env_rules)
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", asset, "--item", "Cross-tenant read",
        "--check-id", "XTENANT", "--status", status,
        "--severity", '{"label": "High"}', "--reasoning", "a tenant read another tenant's record",
    )
    return run_dir


def _store_curated(isolated_dast, run_id, name, *, asset="https://live.example", **overrides):
    payload = {**_curated_finding_payload(), "asset": asset, "source_item": "Cross-tenant read",
               "title": "Cross-tenant read", **overrides}
    path = isolated_dast.root / f"{name}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    isolated_dast.load_command("set-finding")(Namespace(run_id=run_id, file=str(path)))
    return json.loads(
        next(isolated_dast.reports_dir.glob(f"*/{run_id}_*.json")).read_text(encoding="utf-8"))


def test_only_a_verdict_on_the_production_asset_publishes_a_production_answer(isolated_dast):
    """Which VERDICT speaks for production, not which run — the rule `dast verdict` answers a writer with.

    A verdict recorded somewhere else says nothing about production, and deriving from it would assert
    impact nobody measured. One recorded on the production asset has measured it, so the engine answers
    from it rather than leaving each report to phrase the same fact differently.
    """
    isolated_dast.run("init")

    _run_with_stand(isolated_dast, "test-silent-run", tier="test", env_rules="full",
                    asset="https://qa.example")
    # The production asset comes from the SPEC's controlled-write tier, so this run has one even though
    # it reached the test stand. A verdict on any other asset still says nothing about production.
    silent = _store_curated(isolated_dast, "test-silent-run", "silent", asset="https://qa.example")
    assert silent.get("prod_status", "") == "", \
        "a test-stand finding was given a production verdict nobody measured"

    _run_with_stand(isolated_dast, "prod-stand-run", tier="prod", env_rules="controlled-write")
    on_prod = _store_curated(isolated_dast, "prod-stand-run", "on-prod")
    assert on_prod["prod_status"] == "prod-vulnerable", \
        "a verdict on the production asset published no production answer for the vulnerability it found"

    _run_with_stand(isolated_dast, "prod-safe-run", tier="prod", env_rules="controlled-write", status="safe")
    safe = _store_curated(isolated_dast, "prod-safe-run", "on-prod-safe")
    assert safe["prod_status"] == "prod-safe", "a settled safe verdict on production did not carry"

    # An unsettled verdict is not a production answer, even from the stand that is production.
    _run_with_stand(isolated_dast, "prod-open-run", tier="prod", env_rules="controlled-write",
                    status="inconclusive")
    unsettled = _store_curated(isolated_dast, "prod-open-run", "on-prod-open")
    assert unsettled["prod_status"] == "prod-not-validated", \
        "an unsettled verdict on production was published as a settled production claim"

    # The field exists to become a tag the program reads, so the export is where the answer lands or is lost.
    isolated_dast.run("export-findings", "prod-stand-run", "--format", "generic-aist")
    envelope = isolated_dast.read_json(
        isolated_dast.history_dir / "runs" / "prod-stand-run" / "generic-aist-report.json")
    assert envelope["findings"][0]["tags"] == ["dast", "prod-vulnerable"], envelope["findings"][0]["tags"]

    isolated_dast.run("export-findings", "test-silent-run", "--format", "generic-aist")
    from_test = isolated_dast.read_json(
        isolated_dast.history_dir / "runs" / "test-silent-run" / "generic-aist-report.json")
    assert from_test["findings"][0]["tags"] == ["dast"], \
        "a test-stand finding carried a production tag into the exported envelope"


def _cross_validated(isolated_dast, run_id, *, status):
    """A test-stand run that went on to re-test the same finding on the production asset."""
    run_dir = _run_with_stand(isolated_dast, run_id, tier="test", env_rules="full",
                              asset="https://qa.example")
    register_plan_rows(run_dir, "XTENANT", "PRODVAL-XTENANT", item="Cross-tenant read")
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", "https://live.example", "--item", "Cross-tenant read",
        "--check-id", "PRODVAL-XTENANT", "--status", status, "--evidence-files", "evidence/re-test.txt",
        "--reasoning", "the same request on production was refused",
    )
    return run_dir


def test_a_cross_validation_on_production_answers_for_a_finding_found_on_a_test_stand(isolated_dast):
    """The mandatory prod verdict: the finding is found on test and re-tested on the production asset.

    That re-test is the row that speaks for production — the source verdict was never on production and
    says nothing about it. What the report's author wrote about production does not outrank it: a writer
    who never saw the re-test would otherwise tag a finding that reproduced there as not validated.
    """
    isolated_dast.run("init")

    _cross_validated(isolated_dast, "prodval-safe-run", status="safe")
    settled = _store_curated(isolated_dast, "prodval-safe-run", "prodval-safe", asset="https://qa.example")
    assert settled["prod_status"] == "prod-safe", \
        "the production cross-validation did not answer for a finding found on a test stand"

    _cross_validated(isolated_dast, "prodval-vuln-run", status="vuln")
    live = _store_curated(isolated_dast, "prodval-vuln-run", "prodval-vuln", asset="https://qa.example")
    assert live["prod_status"] == "prod-vulnerable", \
        "a test-stand finding that reproduced on production was not published as production-vulnerable"

    _cross_validated(isolated_dast, "prodval-contested-run", status="vuln")
    contested = _store_curated(isolated_dast, "prodval-contested-run", "prodval-contested",
                               asset="https://qa.example", prod_status="prod-not-validated")
    assert contested["prod_status"] == "prod-vulnerable", \
        "the author's guess about production was published over the run's own re-test"


def _report_context(isolated_dast, run_dir, *, asset="https://qa.example"):
    """What a report session is handed for the run's finding, built by the contract's own projector."""
    from dastlib.domain.check_result_models import assigned_verdict_id
    from dastlib.domain.verify_artifact_models import VerificationArtifact
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import agent_input_context, agent_input_projection

    reported = assigned_verdict_id(asset, "XTENANT")
    verify_dir = pathlib.Path(run_folder.verify_dir(str(run_dir.parent), run_dir.name))
    verify_dir.mkdir(parents=True, exist_ok=True)
    (verify_dir / "verify.json").write_text(VerificationArtifact(
        source_verdict_id=reported, item="Cross-tenant read", target=asset, verdict="CONFIRMED",
        decisive_evidence="the independent request reproduced it",
    ).model_dump_json(), encoding="utf-8")
    projection = agent_input_context._Projection(
        runs_dir=str(run_dir.parent), run_id=run_dir.name, project_root=str(isolated_dast.root), reports_dir="",
        boundary=(), target_spec=None,
    )
    return agent_input_projection.project_report(projection, WorkflowJob(
        job_id="report", agent_contract="report", queue_name="report", queue_item="Cross-tenant read",
        scope=[asset], source_verdict_id=reported,
    )).context


def test_a_report_writer_is_handed_the_production_answer_the_report_is_published_with(isolated_dast):
    """The writer describes production from its packet, so a packet without the re-test yields a report
    whose text says production was never checked beside a tag saying it is vulnerable."""
    isolated_dast.run("init")
    run_dir = _cross_validated(isolated_dast, "packet-run", status="vuln")

    production = _report_context(isolated_dast, run_dir).production
    stored = _store_curated(isolated_dast, "packet-run", "packet", asset="https://qa.example")

    assert production.status == stored["prod_status"] == "prod-vulnerable"
    assert [row.verdict.reasoning for row in production.validations] == [
        "the same request on production was refused"]


def test_a_report_on_a_verdict_nobody_graded_fails_as_a_job(isolated_dast):
    """The dispatcher fails one job on this refusal; any other error ends the whole run."""
    from dastlib.workflow.agent_input_models import AgentInputBuildError

    isolated_dast.run("init")
    run_dir = _cross_validated(isolated_dast, "ungraded-run", status="safe")
    recorded = pathlib.Path(run_folder.check_results_file(str(run_dir.parent), run_dir.name))
    rows = json.loads(recorded.read_text(encoding="utf-8"))
    recorded.write_text(json.dumps([{**row, "severity": None} for row in rows]), encoding="utf-8")

    with pytest.raises(AgentInputBuildError, match="carries no severity"):
        _report_context(isolated_dast, run_dir)


def test_a_re_test_citing_a_command_the_run_never_logged_does_not_cost_the_finding_its_report(isolated_dast):
    """The re-test is quoted beside the finding; the report is written from the finding's own evidence."""
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "typo-run", tier="test", env_rules="full", asset="https://qa.example")
    register_plan_rows(run_dir, "XTENANT", "PRODVAL-XTENANT", item="Cross-tenant read")
    isolated_dast.run(
        "check", "--run-id", "typo-run", "--target", "https://live.example", "--item", "Cross-tenant read",
        "--check-id", "PRODVAL-XTENANT", "--status", "not-tested", "--evidence-seqs", "9999",
        "--reasoning", "no production account",
    )

    [re_test] = _report_context(isolated_dast, run_dir).production.validations

    assert re_test.verdict.reasoning == "no production account" and re_test.evidence == ()


def test_a_finding_left_open_on_production_itself_tells_its_writer_why(isolated_dast):
    """No re-test exists to give the cause, so without one stated the writer has to invent it."""
    from dastlib.domain.check_result_models import UNSETTLED_ON_PRODUCTION

    isolated_dast.run("init")
    run_dir = _run_with_stand(
        isolated_dast, "open-on-prod-run", tier="prod", env_rules="controlled-write", status="inconclusive")

    production = _report_context(isolated_dast, run_dir, asset="https://live.example").production

    assert (production.status, production.reason) == ("prod-not-validated", UNSETTLED_ON_PRODUCTION)


def test_a_production_re_test_recorded_after_the_report_reaches_the_published_finding(isolated_dast):
    """The board and the export read the published finding, so a hand-made re-test that changed only the
    recorded rows would leave the client the old answer."""
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "late-run", tier="test", env_rules="full", asset="https://qa.example")
    before = _store_curated(isolated_dast, "late-run", "late", asset="https://qa.example")
    assert before.get("prod_status", "") == ""

    register_plan_rows(run_dir, "XTENANT", "PRODVAL-XTENANT", item="Cross-tenant read")
    isolated_dast.run(
        "check", "--run-id", "late-run", "--target", "https://live.example", "--item", "Cross-tenant read",
        "--check-id", "PRODVAL-XTENANT", "--status", "vuln", "--reasoning", "reproduced on production",
        "--evidence-files", "evidence/re-test.txt",
    )

    [sidecar] = isolated_dast.reports_dir.glob("*/late-run_*.json")
    after = json.loads(sidecar.read_text(encoding="utf-8"))
    assert after["prod_status"] == "prod-vulnerable"
    assert {**after, "prod_status": ""} == {**before, "prod_status": ""}, "publishing again changed the report itself"


@pytest.mark.parametrize("item", ["Cross tenant read", ""])
def test_a_re_test_naming_no_recorded_finding_keeps_the_answer_already_recorded(isolated_dast, capsys, item):
    """A row is replaced by its check id and address, so a misspelt item would take the place of the real
    re-test and then answer for no finding."""
    isolated_dast.run("init")
    run_dir = _cross_validated(isolated_dast, "misspelt-run", status="vuln")
    before = isolated_dast.read_json(run_dir / "check_results.json")
    capsys.readouterr()

    refused = isolated_dast.load_command("check")(Namespace(
        run_id="misspelt-run", target="https://live.example", item=item,
        check_id="PRODVAL-XTENANT", status="safe", hypothesis="", reasoning="refused", evidence_seqs="",
        evidence_files="evidence/re-test.txt", severity=None,
    ))

    assert refused == 3 and "Cross-tenant read" in capsys.readouterr().err
    assert isolated_dast.read_json(run_dir / "check_results.json") == before


def test_a_re_test_without_evidence_does_not_change_the_published_status(isolated_dast, capsys):
    """The published status reaches the client before an audit could withdraw it, and findings may be delivered
    after a failed one."""
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "unproven-run", tier="test", env_rules="full", asset="https://qa.example")
    _store_curated(isolated_dast, "unproven-run", "unproven", asset="https://qa.example")
    register_plan_rows(run_dir, "XTENANT", "PRODVAL-XTENANT", item="Cross-tenant read")
    capsys.readouterr()

    refused = isolated_dast.load_command("check")(Namespace(
        run_id="unproven-run", target="https://live.example", item="Cross-tenant read",
        check_id="PRODVAL-XTENANT", status="vuln", hypothesis="", reasoning="seen in a browser",
        evidence_seqs="9999", evidence_files="", severity=None,
    ))

    assert refused == 3 and "9999" in capsys.readouterr().err
    [sidecar] = isolated_dast.reports_dir.glob("*/unproven-run_*.json")
    assert json.loads(sidecar.read_text(encoding="utf-8")).get("prod_status", "") == ""


def test_a_re_test_of_a_component_production_does_not_run_is_refused_rather_than_ignored(isolated_dast, capsys):
    """No reader looks for a re-test where production has no address, so recording it would lose a person's
    confirmation without a word."""
    isolated_dast.run("init")
    isolated_dast.add_target("prodstand", PROD_STAND_SPEC.replace(
        'test: {rules: full, addresses: {backend: "https://qa.example"}}',
        'test: {rules: full, addresses: {backend: "https://qa.example", hooks: "https://hooks.qa.example"}}',
    ) + """\
  - id: hooks
    required_checks:
      - {id: HOOKS, skill: idor, scope: "hook reads"}
""")
    run_dir = isolated_dast.arm("no-counterpart-run", "prodstand", tier="test", env_rules="full")
    isolated_dast.run(
        "check", "--run-id", "no-counterpart-run", "--target", "https://hooks.qa.example", "--item", "Hook read",
        "--check-id", "HOOKS", "--status", "vuln", "--reasoning", "read another tenant's hook",
    )
    capsys.readouterr()

    refused = isolated_dast.load_command("check")(Namespace(
        run_id="no-counterpart-run", target="https://hooks.live.example", item="Hook read",
        check_id="PRODVAL-HOOKS", status="vuln", hypothesis="", reasoning="reproduced", evidence_seqs="",
        evidence_files="", severity=None,
    ))

    assert refused == 3 and "address" in capsys.readouterr().err
    assert [row["check_id"] for row in isolated_dast.read_json(run_dir / "check_results.json")] == ["HOOKS"]


def test_republishing_a_report_keeps_its_status_when_the_run_names_no_production(isolated_dast):
    """A run whose target declares no production address measures nothing about production, so publishing
    its report again must not erase the status a client already has."""
    isolated_dast.run("init")
    isolated_dast.add_target("prodstand", PROD_STAND_SPEC.replace(
        '  prod: {rules: controlled-write, addresses: {backend: "https://live.example"}}\n', ""))
    isolated_dast.arm("no-prod-run", "prodstand", tier="test", env_rules="full")
    isolated_dast.run(
        "check", "--run-id", "no-prod-run", "--target", "https://qa.example", "--item", "Cross-tenant read",
        "--check-id", "XTENANT", "--status", "vuln", "--severity", '{"label": "High"}',
        "--reasoning", "a tenant read another tenant's record",
    )

    stored = _store_curated(isolated_dast, "no-prod-run", "kept", asset="https://qa.example",
                            prod_status="prod-vulnerable")

    assert stored["prod_status"] == "prod-vulnerable"


def test_an_inconclusive_report_carries_the_run_s_own_production_answer(isolated_dast):
    """An inconclusive report is exported with a production tag like any other, so the engine settles it.

    It travels the same binding as a confirmed finding — the lead a human picks up has to say whether
    production is affected, and an author who never wrote the field is not an author who measured it.
    """
    isolated_dast.run("init")
    _run_with_stand(isolated_dast, "lead-on-prod-run", tier="prod", env_rules="controlled-write")

    payload = {**_inconclusive_finding_payload(), "asset": "https://live.example",
               "source_item": "Cross-tenant read", "title": "Cross-tenant read"}
    path = isolated_dast.root / "lead.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    isolated_dast.load_command("set-inconclusive-finding")(
        Namespace(run_id="lead-on-prod-run", file=str(path)))

    stored = json.loads(
        next(isolated_dast.reports_dir.glob("*/lead-on-prod-run_*.json")).read_text(encoding="utf-8"))
    assert stored["prod_status"] == "prod-vulnerable", \
        "a lead found on the production asset published no production answer"


def test_dast_verdict_still_answers_a_run_whose_production_standing_cannot_be_read(isolated_dast, capsys):
    """A query answers with what it has, and names the one field it could not derive.

    `verdict` answers one recorded row together with the production rows that speak for it, and only
    that selection needs the run's production asset. A report writer is sent here by its contract to
    read a cited result before reusing it, so withholding the record, its reasoning and its evidence
    over a DERIVED field sends the writer to re-investigate a settled question and spend an attempt on
    it. The engine refuses where it writes or attests; this does neither.

    The row this asks for exists; without it the command would refuse for having nothing to show and
    the case would pass without ever reaching the question it is about.
    """
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "torn-verdict-run", tier="prod", env_rules="controlled-write")
    (run_dir / "snapshot" / "target-spec.armed.json").write_text('{"name": "prodstand', encoding="utf-8")

    capsys.readouterr()
    exit_code = isolated_dast.load_command("verdict")(
        Namespace(run_id="torn-verdict-run", item="Cross-tenant read", target="", verdict_id="")
    )
    streams = capsys.readouterr()

    assert exit_code in (0, None), \
        "the writer was refused the record it was told to read, over a field it did not ask for"
    record = json.loads(streams.out)
    assert record["item"] == "Cross-tenant read" and record["reasoning"], \
        f"the record reached its reader without the reasoning a report is written from: {record}"
    assert "prod_status" not in record, \
        "a production verdict was stated for a run whose production standing nobody could read"
    assert "target-spec.armed.json" in streams.err, \
        f"the omitted field was not explained by the artifact behind it: {streams.err!r}"



def test_an_unsettleable_inconclusive_report_is_refused_like_a_confirmed_one(isolated_dast, capsys):
    """Both write boundaries answer a run whose production standing cannot be read the same way.

    A lead is exported with a production tag too, so publishing one over an unreadable armed spec states
    the same unmeasured claim a confirmed finding would — and it leaves by the same exit code.
    """
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "torn-lead-run", tier="prod", env_rules="controlled-write")
    (run_dir / "snapshot" / "target-spec.armed.json").write_text('{"name": "prodstand', encoding="utf-8")

    payload = {**_inconclusive_finding_payload(), "asset": "https://live.example",
               "source_item": "Cross-tenant read", "title": "Cross-tenant read"}
    path = isolated_dast.root / "torn-lead.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    exit_code = isolated_dast.load_command("set-inconclusive-finding")(
        Namespace(run_id="torn-lead-run", file=str(path)))

    assert exit_code == 3, "an unsettleable production standing is a refusal, like every other one"
    refusal = capsys.readouterr().err
    assert "production standing is unknown" in refusal and "target-spec.armed.json" in refusal, \
        f"the refusal named neither the question it could not answer nor the artifact: {refusal!r}"
    assert not list(isolated_dast.reports_dir.glob("*/torn-lead-run_*.json")), \
        "a lead was published although its production standing could not be settled"


def test_a_torn_armed_spec_refuses_the_finding_instead_of_publishing_no_production_answer(
    isolated_dast, capsys
):
    """A half-written spec is not a target that declared no production tier.

    The production asset is read from this file, so taking an unreadable one as "none" publishes, and
    exports, a finding stating that nobody measured production — a claim about the target, made from a
    failure to read the run.
    """
    isolated_dast.run("init")
    run_dir = _run_with_stand(isolated_dast, "torn-spec-run", tier="prod", env_rules="controlled-write")
    (run_dir / "snapshot" / "target-spec.armed.json").write_text('{"name": "prodstand', encoding="utf-8")

    payload = {**_curated_finding_payload(), "asset": "https://live.example",
               "source_item": "Cross-tenant read", "title": "Cross-tenant read"}
    path = isolated_dast.root / "torn.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    exit_code = isolated_dast.load_command("set-finding")(Namespace(run_id="torn-spec-run", file=str(path)))
    assert exit_code == 3, "an unsettleable production standing is a refusal, like every other one"
    refusal = capsys.readouterr().err
    assert "production standing is unknown" in refusal and "target-spec.armed.json" in refusal, \
        f"the refusal named neither the question it could not answer nor the artifact: {refusal!r}"
    assert not list(isolated_dast.reports_dir.glob("*/torn-spec-run_*.json")), \
        "a finding was published although its production standing could not be settled"
