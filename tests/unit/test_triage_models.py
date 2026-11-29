from dastlib.triage import board as triage_board_mod


def test_triage_models_preserve_board_and_export_shapes(isolated_dast):
    triage_models = triage_board_mod.triage_models_mod

    status = triage_models.TriageStatus.model_validate(
        {"key": "action_item", "label": "Action item", "color": "#1f9d55", "ord": 4, "open": True, "kind": "jira"}
    )
    decision = triage_models.TriageDecision.model_validate(
        {"status": "action_item", "jira": "SEC-1", "note": "tracked", "updated_by": "cli", "updated_at": "2026-06-29"}
    )
    run = triage_models.TriageRun(
        run_id="fixture-run",
        date="2026-06-29",
        stand="qa07",
        run_type="deep",
        target="adminui",
        program="camstack",
        vuln=1,
        report="_runs/fixture-run/index.html",
    )
    finding = triage_models.TriageFinding(
        fid="abc123",
        title="Fixture finding",
        program="camstack",
        severity="High",
        report="camstack/fixture.html",
        runs=["fixture-run"],
        status=decision.status,
        jira=decision.jira,
        note=decision.note,
    )

    payload = triage_models.TriageBoardPayload(
        statuses=[status],
        findings=[finding],
        runs=[run],
        edit=True,
        user="alice",
    ).model_dump(mode="json")

    assert payload["statuses"][0]["kind"] == "jira"
    assert payload["findings"][0]["jira"] == "SEC-1"
    assert payload["runs"][0]["program"] == "camstack"
    assert payload["edit"] is True
