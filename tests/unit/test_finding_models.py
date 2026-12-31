import pytest
from dastlib.domain import agent_execution_models, finding_models as finding_models_mod
from dastlib.domain.answer_schema import closed_json_schema
from dastlib.findings import aist_validation
from jsonschema import Draft202012Validator

_FINDING_TARGET = """\
name: finding-web
description: A web target whose run a finding is filed against.
component_type: spa-frontend
product_family: finding
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://finding.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: finding-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_curated_finding_dataclass_preserves_existing_json_shape(isolated_dast):

    payload = {
        "target": "mediaserver",
        "title": "Fixture SSRF verification path",
        "asset": "https://fixture.example.invalid",
        "severity": {
            "label": "High",
            "score": 8.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L",
        },
        "summary": "Fixture finding used to verify dataclass roundtrip.",
        "impact": [
            "The rendered finding report is available for triage indexing.",
            "The triage export/import roundtrip preserves the human status.",
        ],
        "steps": [
            {
                "action": "Open the logged snapshot command trail",
                "request": "Open the run report Command log for the linked sequence.",
                "meaning": "The linked sequence is rendered under the finding step.",
                "from_seqs": [1],
            }
        ],
        "evidence": [
            {
                "label": "Fixture evidence",
                "snippet": "This report exists to exercise set-finding and triage refresh.",
            }
        ],
        "prod_status": "prod-safe",
        "remediation": "Keep the report-writer path stable while larger refactors land.",
        "references": ["CWE-918"],
        "source_item": "Fixture SSRF verification path",
    }

    finding = finding_models_mod.CuratedFinding.model_validate(payload)

    assert finding.target == "mediaserver"
    assert finding.severity.label == "High"
    assert finding.severity.score == 8.1
    assert finding.steps[0].from_seqs == [1]
    assert finding.evidence[0].label == "Fixture evidence"
    assert finding.model_dump(by_alias=True, exclude_unset=True) == payload


def test_a_single_impact_sentence_reaches_the_report_as_a_bullet(isolated_dast):
    """A bare-string impact reaches the stored and rendered report as a one-item list, on the path that writes it.

    An agent writing one impact sentence writes it as a bare string — the agent contracts describe `impact` as a
    list, and a finding with one impact is the ordinary case. Under the design this replaced, a scalar in a list
    field was filtered out, so the sentence vanished from the rendered report and the triager read a finding with
    no stated impact. It has to arrive as the one-item list the agent meant.
    """
    import json
    from argparse import Namespace

    isolated_dast.run("init")
    isolated_dast.add_target("finding-web", _FINDING_TARGET)
    run_id = "2026-08-20_prod_deep_finding-web"
    isolated_dast.arm(run_id, "finding-web")
    isolated_dast.run("reindex")
    payload_path = isolated_dast.root / "finding.json"
    payload_path.write_text(
        json.dumps(
            {
                "target": "finding-web",
                "title": "Bare-string impact reaches the triager's report",
                "asset": "https://fixture.example.invalid",
                "severity": {"label": "Medium", "score": 6.5, "cvss_vector": ""},
                "summary": "One impact sentence, written as a string.",
                "impact": "An attacker reads another tenant's finding reports.",
                "references": "CWE-284",
                "cwe": 284,
                "endpoints": [
                    {
                        "protocol": "https",
                        "host": "fixture.example.invalid",
                        "path": "reports/{id}",
                    }
                ],
                # One cited seq, written bare. Without the field's tolerance this raises out of `from_dict` and the
                # command writes no report at all — the loudest failure in the module, on an ordinary input.
                "steps": [{"action": "Request the report route", "from_seqs": 41}],
                "prod_status": "prod-safe",
                "remediation": "Scope the report route to the caller's own program.",
                "source_item": "Bare-string impact reaches the report",
            }
        ),
        encoding="utf-8",
    )

    isolated_dast.load_command("set-finding")(Namespace(run_id=run_id, file=str(payload_path)))

    written = next(path for path in (isolated_dast.reports_dir / "finding").glob("*bare-string-impact*.json"))
    stored = json.loads(written.read_text(encoding="utf-8"))
    assert stored["impact"] == ["An attacker reads another tenant's finding reports."]
    assert stored["references"] == ["CWE-284"]
    assert stored["steps"][0]["from_seqs"] == [41]
    rendered = written.with_suffix(".html").read_text(encoding="utf-8")
    assert "<li>An attacker reads another tenant's finding reports.</li>" in rendered, (
        "the impact sentence did not reach the rendered report as a bullet"
    )
    # A plain value is escaped by `html.escape(..., quote=True)`, so an apostrophe is `&#x27;`; jinja2's
    # autoescape alone would write `&#39;`.
    assert "<h1>Bare-string impact reaches the triager&#x27;s report</h1>" in rendered


def test_an_inconclusive_report_decodes_its_row_models_and_keeps_an_integer_seq(isolated_dast):
    """The row models under an inconclusive finding decode into models, and an activity seq stays an integer.

    Undeclared, a citation or evidence-trail entry stays a dict and the attribute read raises — which is what
    aborts `set-inconclusive-finding` inside the renderer, losing the report the agent just wrote. The seq is
    asserted to be the integer the input carried, because the white-box renderer keys its deep link on it.
    """
    payload = {
        "title": "Callback-dependent SSRF needs an operator-held OOB host",
        "citations": [
            {"file": "demo-ui/src/labels.ts", "language": "typescript", "lines": "40-52"},
        ],
        "evidence_trail": [
            {"seq": 1401, "why": "issued the request whose callback never arrived"},
        ],
        "blocking_precondition": "An operator-held out-of-band callback host.",
    }

    finding = finding_models_mod.InconclusiveFinding.model_validate(payload)

    assert finding.citations[0].file.endswith(".ts")
    assert finding.citations[0].language == "typescript"
    assert finding.evidence_trail[0].seq == 1401
    assert isinstance(finding.evidence_trail[0].seq, int)


def test_one_business_impact_sentence_reaches_the_inconclusive_report(isolated_dast):
    """`Bullets` on the inconclusive side, where the section is gated on the list being non-empty.

    The renderer drops the whole "Business impact" heading when the list is empty, so an agent writing one sentence
    as a bare string loses the section — the same harm as on the curated side, on the finding class this workspace
    produces most of.
    """
    models = finding_models_mod

    finding = models.InconclusiveFinding.model_validate(
        {"title": "t", "business_impact": "One sentence about the impact.", "blocking_precondition": "One block."}
    )

    assert finding.business_impact == ["One sentence about the impact."]
    assert finding.blocking_precondition == ["One block."]


def _finding(**fields):
    """A finding whose other required facts are already satisfied, so one field is under test."""
    return finding_models_mod.CuratedFinding.model_validate(
        {
            "target": "mediaserver",
            "title": "Fixture finding",
            "asset": "https://fixture.example.invalid",
            "summary": "Fixture summary.",
            "source_item": "fixture-item",
            "cwe": 79,
            "service": "https",
            "component_name": "fixture-component",
            "severity": {"label": "Medium"},
            **fields,
        }
    )


def _inconclusive(**fields):
    """The other shape, built from the same facts, so the refusal can be read against both."""
    return finding_models_mod.InconclusiveFinding.model_validate(
        {
            "target": "mediaserver",
            "title": "Fixture lead",
            "asset": "https://fixture.example.invalid",
            "summary": "Fixture summary.",
            "source_item": "fixture-item",
            "cwe": 79,
            "service": "https",
            "component_name": "fixture-component",
            "severity_estimate": "Medium",
            **fields,
        }
    )


@pytest.mark.parametrize("kind", ["curated", "inconclusive"])
@pytest.mark.parametrize(("fields", "accepted"), [
    ({}, True),
    ({"cwe": 0}, False),
    ({"cwe": 0, "vulnerability_ids": ["CVE-2026-1234"]}, True),
    ({"cwe": -1}, False),
    ({"service": "", "component_name": ""}, False),
    ({"service": " "}, True),
    ({"component_name": " ", "component_version": "1"}, True),
    ({"service": "", "component_name": "", "endpoints": [
        {"protocol": "https", "host": "fixture.example.invalid", "port": 443, "path": "login"},
    ]}, True),
    ({"component_name": "", "component_version": "1"}, False),
    ({"title": ""}, False),
])
def test_authored_schema_and_publication_accept_the_same_finding(kind, fields, accepted):
    finding = (_finding if kind == "curated" else _inconclusive)(**fields)
    payload_model = (agent_execution_models.CuratedReportPayload if kind == "curated"
                     else agent_execution_models.InconclusiveReportPayload)
    schema = closed_json_schema(payload_model)
    output = {"kind": kind, "finding": finding.model_dump(mode="json")}
    assert Draft202012Validator(schema).is_valid(output) is accepted
    assert (not finding_models_mod.integration_signal_errors(finding)) is accepted


@pytest.mark.parametrize(("fields", "path"), [
    ({"title": " "}, "$.title"), ({"endpoints": [{"protocol": "https", "host": " "}]}, "$.endpoints[0].host"),
])
def test_a_finding_whose_required_text_is_only_whitespace_is_refused(fields, path):
    (refusal,) = finding_models_mod.integration_signal_errors(_finding(**fields))

    assert path in refusal
    assert refusal.code == "MISSING_REQUIRED_FIELD"


def test_an_ungraded_finding_is_refused_by_the_name_its_own_author_writes(isolated_dast):
    """An ungraded finding is dropped from the envelope at export, with nobody left to ask.

    Each shape keeps its grade in a different field, so the refusal names the one this author fills —
    told the other shape's name, a writer corrects a key its payload has no equivalent of and spends
    the turn. A production verdict is the neighbouring vocabulary and is not required the same way,
    because a target with no production tier has none to give.
    """
    hint = "write the grade alone; what qualifies it stays in the verdict"
    vocabulary = list(finding_models_mod.GRADES)

    curated = finding_models_mod.authored_vocabulary_errors(_finding(severity={}))
    inconclusive = finding_models_mod.authored_vocabulary_errors(_inconclusive(severity_estimate=""))

    assert curated == (f"severity.label '' must be one of {vocabulary} — {hint}",)
    assert inconclusive == (f"severity_estimate '' must be one of {vocabulary} — {hint}",)
    assert finding_models_mod.authored_vocabulary_errors(_finding(prod_status="")) == ()


def test_a_value_exactly_at_its_column_width_is_authored_without_complaint(isolated_dast):

    at_limit = _finding(component_version="v" * 100)

    assert at_limit.component_version == "v" * 100
    assert finding_models_mod.authored_vocabulary_errors(at_limit) == ()


def test_one_character_past_the_column_width_is_refused_while_its_author_can_shorten_it(isolated_dast):

    errors = finding_models_mod.authored_vocabulary_errors(_finding(component_version="v" * 101))

    assert len(errors) == 1
    assert "component_version is 101 characters" in errors[0]
    assert "at most 100" in errors[0]


@pytest.mark.parametrize(("refused", "accepted"), [
    ({"payload": "CONNECT\n\n\x00"}, {"payload": "CONNECT\n\n^@"}),
    ({"severity": {"label": "High", "score": "8.1 (estimated)"}}, {"severity": {"label": "High", "score": "8.1"}}),
])
def test_what_the_export_would_leave_out_is_refused_while_its_author_can_rewrite_it(isolated_dast, refused, accepted):
    assert len(aist_validation.authoring_errors(_finding(**refused))) == 1
    assert aist_validation.authoring_errors(_finding(**accepted)) == ()


def test_a_version_carrying_its_own_provenance_sentence_is_refused_at_authoring(isolated_dast):

    narrated = (
        "sample-release-v1 (invented prose exceeds the allowed version field; "
        "a compact identifier must be supplied separately from this explanatory fixture sentence)"
    )

    errors = finding_models_mod.authored_vocabulary_errors(_finding(component_version=narrated))

    assert errors and f"component_version is {len(narrated)} characters" in errors[0]
    # The author is told where the sentence belongs rather than having it moved for them.
    assert "stays in the verdict" in errors[0]


def test_a_width_declared_on_a_nested_field_is_enforced_from_the_finding(isolated_dast):

    errors = finding_models_mod.authored_vocabulary_errors(
        _finding(severity={"label": "High", "cvss_vector": "C" * 118})
    )

    assert errors and "cvss_vector is 118 characters" in errors[0]
    assert "cvssv3" in errors[0]


def test_a_production_verdict_has_exactly_one_spelling_in_both_shapes(isolated_dast):
    """One name, read by one field, with no alias branch — a stored `prod_note` states nothing.

    Pinned because an alias here would be a fallback that never ends: every reader would carry the
    branch, and a stored file would never have to be brought onto the name the engine publishes from.
    """
    for shape, extra in (
        (finding_models_mod.CuratedFinding, {}),
        (finding_models_mod.InconclusiveFinding, {"severity_estimate": "Low"}),
    ):
        assert shape.model_validate({"prod_status": "prod-safe", **extra}).prod_status == "prod-safe"
        assert shape.model_validate({"prod_note": "prod-safe", **extra}).prod_status == ""


def test_a_stored_finding_wider_than_its_column_still_reads(isolated_dast):
    """Reading is tolerant: a finding written before a width was declared costs its own field at most."""

    stored = finding_models_mod.CuratedFinding.model_validate({"component_version": "v" * 118, "title": "t"})

    assert len(stored.component_version) == 118
    assert stored.title == "t"


def test_an_inconclusive_report_states_its_production_verdict_on_the_page(isolated_dast):
    """The published page is what a triager opens, and the production verdict is why they opened it.

    Pinned because the field and the template are two files: a rename that satisfies the model leaves
    the badge reading an attribute that no longer exists, and Jinja renders an absent one as nothing.
    """
    import sqlite3

    from dastlib import layout as layout_mod
    from dastlib.reporting import findings as finding_reports_mod

    # The renderer reads logged commands for each cited step; this finding cites none.
    connection = sqlite3.connect(":memory:")
    connection.execute(
        "CREATE TABLE activity (run_id TEXT, seq INTEGER, command TEXT, evidence_file TEXT, source TEXT)")

    rendered = finding_reports_mod.render_inconclusive_finding(
        connection,
        "run-1",
        {
            "title": "Fixture finding",
            "severity_estimate": "Medium",
            "prod_status": "prod-vulnerable",
            "summary": "What the defect is.",
        },
        str(isolated_dast.reports_dir),
        layout=layout_mod.resolve_project_layout(env=isolated_dast.env),
    )

    assert "Prod: prod-vulnerable" in rendered
