"""The verification artifact: what its field declarations buy, at the reader that depends on them.

Which case holds which declaration is `domain_base`'s "What holds a field DECLARATION, by field shape" — read it
there. These are `Text` fields with no alias and no `OmitWhenBlank`, so two of those shapes apply: the absent
key, which holds all fields at once, and a malformed value, which holds the one the index writes to a column.
"""

import json
from dataclasses import astuple

from dastlib.domain import verify_artifact_models as verify_artifact_models_mod
from dastlib.store import indexing as indexing_mod

_VERIFY_TARGET = """\
name: verify-web
description: A web target whose run carries a verification artifact.
component_type: spa-frontend
product_family: verify
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://verify.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: verify-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_a_verify_artifact_missing_every_key_reads_as_blanks_rather_than_raising(isolated_dast):
    """Holds every declaration at once: deletion, rename and a wrong type each turn one read into a raise.

    `indexing` reads three of these fields off `jload(path, {})`, which answers `{}` for a file that is empty,
    unparsable or absent — and the loop that does it is unguarded, so a read that raises costs the whole
    `dast reindex`, not the artifact. An artifact written before a field existed omits the key the same way.
    """
    models = verify_artifact_models_mod

    empty = models.VerificationArtifact.model_validate({})

    assert (
        empty.item,
        empty.target,
        empty.verdict,
        empty.decisive_evidence,
        empty.prod_scope_hypothesis,
        empty.follow_up,
    ) == ("", "", "", "", "", "")


def test_every_field_the_verify_agent_is_told_to_write_is_readable(isolated_dast):
    """The keys `.claude/agents/dast-verify.md` names, read back as the text a human gets.

    Two of them — `decisive_evidence` and `follow_up` — have no engine reader, so this is the only place the
    correspondence with the verify contract is visible at all. The unmodelled key is here for the other
    direction: the contract gains a field before this code models it, which is the ordinary order of events.
    """
    payload = {
        "item": "Header trust candidate",
        "target": "api.example.test",
        "verdict": "FALSE-POSITIVE",
        "decisive_evidence": "proxy strips forged header",
        "prod_scope_hypothesis": "likely-prod",
        "follow_up": "retest against prod ingress",
        "severity": "medium",
    }

    artifact = verify_artifact_models_mod.VerificationArtifact.model_validate(payload)

    assert artifact.item == "Header trust candidate"
    assert artifact.target == "api.example.test"
    assert artifact.verdict == "FALSE-POSITIVE"
    assert artifact.decisive_evidence == "proxy strips forged header"
    assert artifact.prod_scope_hypothesis == "likely-prod"
    assert artifact.follow_up == "retest against prod ingress"
    assert artifact.severity == "medium", "a key the verify contract may add before this code models it was lost"


def test_a_verify_field_written_as_an_object_costs_that_field_and_not_the_reindex(isolated_dast):
    """`dast reindex` indexes the run, and the column gets text.

    `prod_scope_hypothesis` goes straight into a sqlite column, so an agent writing it as a nested object —
    `{"tier": "prod", "why": …}`, a natural thing to write — reaches the driver as a `dict`. Undeclared, the
    driver refuses the bind and `reindex` exits non-zero on the whole run; declared, `Text` coerces it away and
    the run indexes with the field lost and nothing else.
    """
    isolated_dast.add_target("verify-web", _VERIFY_TARGET)
    run_id = "2026-08-20_prod_deep_verify-web"
    run_dir = isolated_dast.arm(run_id, "verify-web")
    # The malformed value is the subject, so the artifact is written as the agent wrote it: the verify-job
    # applicator validates its own results and cannot produce this shape. The run around it is armed by
    # the product's own `snapshot` and `plan-build`.
    artifact_path = run_dir / "artifacts" / "verify" / "header-trust.json"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_path.write_text(
        json.dumps(
            {
                "item": "Header trust candidate",
                "verdict": "CONFIRMED",
                "prod_scope_hypothesis": {"tier": "prod", "why": "shared ingress"},
            }
        ),
        encoding="utf-8",
    )

    reindexed = isolated_dast.run("reindex")

    assert "reindexed" in reindexed.stdout
    rows = isolated_dast.db_rows(
        "SELECT item, status, detail FROM artifact_records WHERE run_id=? AND artifact_type='verify'",
        (run_id,),
    )

    assert len(rows) == 1, f"the verify artifact did not reach the index: {rows}"
    item, status, detail = rows[0]
    assert (item, status) == ("Header trust candidate", "CONFIRMED")
    # The object's content is what must not be there. Which value `indexing` falls back to is that reader's own
    # choice, and the case below is what holds it.
    assert detail and "shared ingress" not in detail, detail


def test_a_verify_artifact_reaches_the_run_index_under_its_own_fields(isolated_dast):
    """The reader's happy path: the three fields it takes, in the row it builds."""
    runtime = isolated_dast.load_runtime()
    run_id = "fixture-run"
    artifact_path = isolated_dast.history_dir / "runs" / run_id / "artifacts" / "verify" / "header-trust.json"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_path.write_text(
        json.dumps(
            {
                "item": "Header trust candidate",
                "verdict": "CONFIRMED",
                "decisive_evidence": "forged header reaches admin endpoint",
                "prod_scope_hypothesis": "likely-prod-because-shared-ingress",
                "follow_up": "cross-check on prod",
            }
        ),
        encoding="utf-8",
    )

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]

    assert (
        "fixture-run",
        "verify",
        "Header trust candidate",
        "CONFIRMED",
        "likely-prod-because-shared-ingress",
    ) in rows
