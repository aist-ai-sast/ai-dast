import json
from dataclasses import astuple

from dastlib.store import indexing as indexing_mod


def test_discovery_artifact_dataclasses_preserve_index_records(isolated_dast):
    runtime = isolated_dast.load_runtime()
    run_id = "fixture-run"
    artifact_path = isolated_dast.history_dir / "runs" / run_id / "artifacts" / "discovery.json"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_path.write_text(
        json.dumps(
            {
                "version_fingerprints": [
                    {"component": "nginx", "version": "1.25.3", "asset": "a.example.test", "how": "Server header"},
                    {"component": "nginx", "version": "1.24.0", "asset": "b.example.test", "how": "Server header"},
                ],
                "cves_checked": [{"id": "CVE-2026-0001", "status": "not-applicable", "reason": "patched"}],
                "new_checks": [
                    {
                        "item": "request smuggling probe",
                        "status": "safe",
                        "skill": "request-smuggling",
                        "scope": "proxy chain",
                        "reason": "front end and back end agreed on framing",
                        "evidence_seqs": "41,42",
                    }
                ],
                "candidate_findings": [
                    {
                        "title": "Header trust candidate",
                        "verdict": "inconclusive",
                        "hypothesis": "forwarded chain trust",
                    }
                ],
                "security_signals": [
                    {
                        "id": "inspector/pkg/flask",
                        "provider": "inspector",
                        "source_tier": "prod",
                        "source_account": "123456789012",
                        "source_region": "us-east-1",
                        "package": "flask",
                        "known_version": "3.0.0",
                        "severity": "high",
                        "mapped_target_surface": "orbit-backend",
                        "correlation_type": "package-match",
                        "validation_status": "pending",
                    }
                ],
                "signal_correlations": [
                    {
                        "signal_id": "inspector/pkg/flask",
                        "target_surface": "orbit-backend",
                        "correlation_type": "deployed-version-match",
                        "rationale": "resolved target uses flask package family",
                        "validation_status": "candidate",
                    }
                ],
                "advisory_correlations": [
                    {
                        "advisory_id": "CVE-2026-9999",
                        "advisory_source": "nvd",
                        "subject": "flask",
                        "severity": "high",
                        "applicability": "candidate",
                        "detail": "matches version pin",
                    }
                ],
                "validation_candidates": [
                    {
                        "item": "Validate flask advisory against orbit-backend",
                        "target_surface": "orbit-backend",
                        "source_signals": ["inspector/pkg/flask"],
                        "status": "pending",
                        "reason": "package match plus advisory correlation",
                    }
                ],
                "skill_growth": [{"skill": "trusted-headers", "note": "add proxy trust pattern"}],
            }
        ),
        encoding="utf-8",
    )

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]

    version_rows = [row for row in rows if row[1] == "discovery-version"]
    # One index row per established version, keyed by asset: a pool run reads the same component off several
    # endpoints, and a component-only key made the second overwrite the first.
    assert [(row[2], row[3]) for row in version_rows] == [
        ("a.example.test/nginx", "observed"),
        ("b.example.test/nginx", "observed"),
    ]
    assert "1.25.3" in version_rows[0][4] and "1.24.0" in version_rows[1][4]
    assert ("fixture-run", "discovery-cve", "CVE-2026-0001", "not-applicable", "patched") in rows
    assert (
        "fixture-run",
        "discovery-check",
        "request smuggling probe",
        "safe",
        "request-smuggling | proxy chain | front end and back end agreed on framing | evidence seqs: 41,42",
    ) in rows
    assert (
        "fixture-run",
        "discovery-candidate",
        "Header trust candidate",
        "inconclusive",
        "forwarded chain trust",
    ) in rows
    assert (
        "fixture-run",
        "discovery-signal",
        "inspector/pkg/flask",
        "pending",
        "inspector | high | orbit-backend | package-match | 3.0.0",
    ) in rows
    assert (
        "fixture-run",
        "discovery-signal-correlation",
        "inspector/pkg/flask",
        "candidate",
        "resolved target uses flask package family",
    ) in rows
    assert (
        "fixture-run",
        "discovery-advisory-correlation",
        "CVE-2026-9999",
        "candidate",
        "nvd | flask | matches version pin",
    ) in rows
    assert (
        "fixture-run",
        "discovery-validation-candidate",
        "Validate flask advisory against orbit-backend",
        "pending",
        "orbit-backend | inspector/pkg/flask | package match plus advisory correlation",
    ) in rows
    assert any(row[:3] == ("fixture-run", "discovery-skill-growth", "trusted-headers") for row in rows)


def test_a_row_the_agent_wrote_as_a_bare_string_still_reaches_the_run_index(isolated_dast):
    """A candidate or a proposed skill change named by a bare string, which the contracts allow.

    Dropped instead of wrapped, the row vanishes from the run index with nothing saying so — and these two are the
    discovery agent's own output, the rows a human reads to see what the run proposed beyond the floor.
    """
    import json

    runtime = isolated_dast.load_runtime()
    run_id = "discovery-bare-rows"
    artifacts = isolated_dast.history_dir / "runs" / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "discovery.json").write_text(
        json.dumps(
            {
                "candidate_findings": ["Header trust candidate", {"item": "A dict-shaped one"}],
                "skill_growth": ["authn-bypass.md", {"skill": "authz-matrix.md"}],
            }
        ),
        encoding="utf-8",
    )

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]
    candidates = [row[2] for row in rows if row[1] == "discovery-candidate"]
    growth = [row[2] for row in rows if row[1] == "discovery-skill-growth"]

    assert candidates == ["Header trust candidate", "A dict-shaped one"]
    assert growth == ["authn-bypass.md", "authz-matrix.md"]


def test_a_field_written_as_the_wrong_shape_yields_no_rows_rather_than_phantom_ones(isolated_dast):
    """A mapping or a string where a list of rows belongs contributes nothing to the index.

    Iterated instead of refused, a mapping yields one row named after each of its KEYS and a string one row per
    character — rows a human then reads as things the discovery agent proposed, none of which it did.
    """
    import json

    runtime = isolated_dast.load_runtime()
    run_id = "discovery-wrong-shapes"
    artifacts = isolated_dast.history_dir / "runs" / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "discovery.json").write_text(
        json.dumps({"candidate_findings": {"a": 1, "b": 2}, "skill_growth": "authn.md"}),
        encoding="utf-8",
    )

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]

    assert [row for row in rows if row[1] == "discovery-candidate"] == []
    assert [row for row in rows if row[1] == "discovery-skill-growth"] == []
    # The artifact still registers as present, so a human can see the run had one and that it said nothing usable.
    assert any(row[1] == "discovery" for row in rows)


def test_every_row_type_that_is_settled_by_measurement_takes_the_same_evidence_key(isolated_dast):
    """An agent grounding each row in the activity log writes one key on all of them, in one shape.

    Declared per row the shapes drift, and the drift is silent both ways: a row typed as text answers
    `""` for the list an agent wrote, and a row that declares nothing at all keeps the spelling raw as an
    extra. One declaration is what makes `"41,42"`, `[463, 476]` and `12` the same claim on every row.

    Each member carries the spelling its own declaration would have mishandled, so reverting the
    inheritance on any one row fails this case rather than only on the one that moved furthest.
    """
    import json

    from dastlib.domain import artifact_models

    artifact = artifact_models.DiscoveryArtifact.model_validate(
        json.loads(
            json.dumps(
                {
                    "cves_checked": [
                        {
                            "id": "CVE-2026-0002",
                            "status": "not-applicable",
                            "reason": "measured, not inferred",
                            "evidence_seqs": "463,476",
                        },
                    ],
                    "new_checks": [{"item": "probe", "status": "safe", "evidence_seqs": "41,42"}],
                    "version_fingerprints": [{"component": "nginx", "version": "1.25.3", "evidence_seqs": 12}],
                }
            )
        )
    )

    assert [row.evidence_seqs for row in artifact.cves_checked] == [[463, 476]]
    assert [row.evidence_seqs for row in artifact.new_checks] == [[41, 42]]
    assert [row.evidence_seqs for row in artifact.version_fingerprints] == [[12]]


def test_a_cve_row_settled_by_measurement_cites_it_in_the_run_index(isolated_dast):
    """The row the operator reads carries what settled it. A CVE verdict reached by live measurement had
    nowhere to put its evidence but inside the prose of `reason`, so the index row said nothing about how
    the verdict was reached — which is the whole value of recording the seqs."""
    import json

    runtime = isolated_dast.load_runtime()
    run_id = "discovery-cve-evidence"
    artifacts = isolated_dast.history_dir / "runs" / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "discovery.json").write_text(
        json.dumps(
            {
                "cves_checked": [
                    {
                        "id": "CVE-2026-0003",
                        "status": "not-applicable",
                        "reason": "the parameter is not reachable",
                        "evidence_seqs": [463, 476],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]

    assert [row for row in rows if row[1] == "discovery-cve"] == [
        (
            run_id,
            "discovery-cve",
            "CVE-2026-0003",
            "not-applicable",
            "the parameter is not reachable | evidence seqs: 463,476",
        )
    ]
