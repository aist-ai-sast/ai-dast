"""A finding's production counterpart is its own asset's production address, and a stand is not production."""

from dastlib.domain.check_result_models import PublishedCheckResult
from dastlib.domain.production_surface import ProductionSurface

STAGE_RUN = ProductionSurface(
    addresses={"admin": "https://admin-v2.example.com", "site": "https://example.com"},
    tested={"admin": "https://stage2-admin.example.com", "site": "https://stage2.example.com"},
)


def _on(target, asset=""):
    return PublishedCheckResult(target=target, asset=asset)


def test_a_stand_finding_is_validated_at_its_own_assets_production_address():
    assert STAGE_RUN.counterpart(_on("https://stage2-admin.example.com/api/users", "admin")) == (
        "https://admin-v2.example.com")
    assert STAGE_RUN.counterpart(_on("https://stage2.example.com/", "site")) == "https://example.com"


def test_the_address_a_finding_was_made_at_does_not_choose_its_production_counterpart():
    """A related host, or a host two assets share, is still about the asset its work named."""
    assert STAGE_RUN.counterpart(_on("https://sso.other.example.org", "site")) == "https://example.com"
    assert STAGE_RUN.counterpart(_on("https://stage2.example.com/admin", "admin")) == "https://admin-v2.example.com"


def test_a_finding_about_no_single_asset_has_no_counterpart_and_says_so():
    whole = _on("https://stage2.example.com")
    assert STAGE_RUN.counterpart(whole) == ""
    assert not STAGE_RUN.owes_validation(whole)
    assert "about no single asset" in STAGE_RUN.unvalidated_reason(whole)


def test_a_stand_addressed_under_the_production_apex_is_not_production():
    assert not STAGE_RUN.holds(_on("https://stage2.example.com", "site"))
    assert not STAGE_RUN.holds(_on("https://stage2-admin.example.com/x", "admin"))


def test_a_production_address_itself_is_production():
    assert STAGE_RUN.holds(_on("https://admin-v2.example.com/users", "admin"))


def test_a_production_run_holds_every_finding_about_the_assets_it_tested_there():
    """On any host, scheme or port: the run tested production, so its verdict is a production verdict."""
    production_run = ProductionSurface(
        addresses={"site": "https://example.com", "admin": "https://admin-v2.example.com"},
        tested={"site": "https://example.com", "admin": "https://admin-v2.example.com"},
    )
    for finding in (_on("https://api.example.com", "site"), _on("http://admin-v2.example.com:8443/x", "admin"),
                    _on("https://api.example.com", "api.example.com"), _on("https://login.example.net", "identity")):
        assert production_run.holds(finding)
        assert not production_run.owes_validation(finding)
        assert production_run.unvalidated_reason(finding) == ""


def test_a_single_asset_target_answers_every_finding_with_its_one_production_host():
    surface = ProductionSurface(addresses={"app": "https://prod.example.com"}, tested={"app": "https://qa.example.net"})
    assert surface.counterpart(_on("https://qa.example.net/api", "app")) == "https://prod.example.com"
    assert surface.counterpart(_on("https://elsewhere.example.org", "app")) == "https://prod.example.com"


def test_a_target_without_a_production_tier_has_an_empty_surface():
    assert not ProductionSurface(addresses={}, tested={"app": "https://qa.example.net"})


def test_a_finding_on_a_component_production_does_not_carry_owes_no_production_validation():
    """Production runs only some of the components a stand runs: a finding on one it lacks has nothing there
    to validate, so it owes no prodval job and is prod-not-validated rather than an open gap."""
    from dastlib.domain import check_result_models, verdict_queues
    from dastlib.domain.analysis_models import PROD_NOT_VALIDATED
    from dastlib.domain.check_result_models import RecordedCheckResults
    from dastlib.domain.workflow_models import DerivedQueueName

    surface = ProductionSurface(
        addresses={"site": "https://example.com"},
        tested={"site": "https://stage2.example.com", "webhooks": "https://hooks.stage2.example.net"},
    )
    assert surface.counterparts() == ("https://example.com",)

    rows = RecordedCheckResults.from_list([
        {"check_id": "XSS-site", "item": "search", "target": "https://stage2.example.com/q", "status": "vuln",
         "asset": "site"},
        {"check_id": "SIG-hooks", "item": "replay", "target": "https://hooks.stage2.example.net/cb", "status": "vuln",
         "asset": "webhooks"},
    ])
    owed = verdict_queues.queue_candidates(DerivedQueueName.PRODVAL, rows, production=surface)
    assert [candidate.item for candidate in owed] == ["search"]
    answer = check_result_models.production_answer(rows.rows, rows.rows[1], surface)
    assert answer.status == PROD_NOT_VALIDATED
    assert "no production address is declared for 'webhooks'" in answer.reason


def test_a_stand_on_another_port_of_the_production_host_is_not_production():
    surface = ProductionSurface(addresses={"app": "https://app.example.com"}, tested={"app": "https://app.example.com:8443"})
    assert not surface.holds(_on("https://app.example.com:8443/api", "app"))
    assert surface.owes_validation(_on("https://app.example.com:8443/api", "app"))
    assert surface.holds(_on("https://app.example.com/api", "app"))


def test_a_finding_in_a_dependency_is_validated_where_that_dependency_s_own_production_is():
    """Whether the target has one part or several, and never at the target's own production."""
    for parts in (("site",), ("site", "admin")):
        surface = ProductionSurface(
            addresses={part: f"https://{part}.example.com" for part in parts},
            tested={part: f"https://{part}.stage.example.net" for part in parts},
            dependencies={"identity": "https://login.example.com"})
        inside = _on("https://site.stage.example.net/login", "identity")
        assert surface.counterpart(inside) == "https://login.example.com"
        assert surface.owes_validation(inside) and not surface.holds(inside)
        assert "https://login.example.com" in surface.counterparts()
        assert surface.holds(_on("https://login.example.com/token", "identity"))

        unknown = _on("https://ledger.stage.example.net", "ledger")
        assert not surface.owes_validation(unknown)
        assert "no production address is declared for 'ledger'" in surface.unvalidated_reason(unknown)


def test_a_run_on_production_owes_no_second_look_at_a_dependency_there():
    there = {"site": "https://example.com"}
    assert not ProductionSurface(
        addresses=there, tested=there, dependencies={"identity": "https://login.example.com"}).may_owe_validation()
