"""A finding's production counterpart is its own asset's production address, and a stand is not production."""

from dastlib.domain.production_surface import ProductionSurface

STAGE_RUN = ProductionSurface(
    addresses={"admin": "https://admin-v2.example.com", "site": "https://example.com"},
    tested={"admin": "https://stage2-admin.example.com", "site": "https://stage2.example.com"},
)


def test_a_stand_finding_is_validated_at_its_own_assets_production_address():
    assert STAGE_RUN.counterpart("https://stage2-admin.example.com/api/users") == "https://admin-v2.example.com"
    assert STAGE_RUN.counterpart("https://stage2.example.com/") == "https://example.com"


def test_a_host_below_a_tested_address_belongs_to_that_asset():
    assert STAGE_RUN.counterpart("https://api.stage2.example.com") == "https://example.com"


def test_a_target_no_asset_owns_has_no_counterpart():
    assert STAGE_RUN.counterpart("https://unrelated.example.org") == ""


def test_a_stand_addressed_under_the_production_apex_is_not_production():
    assert not STAGE_RUN.holds("https://stage2.example.com")
    assert not STAGE_RUN.holds("https://stage2-admin.example.com/x")


def test_a_production_address_itself_is_production():
    assert STAGE_RUN.holds("https://admin-v2.example.com/users")


def test_a_production_run_holds_every_host_of_the_assets_it_tested_there():
    production_run = ProductionSurface(
        addresses={"site": "https://example.com", "admin": "https://admin-v2.example.com"},
        tested={"site": "https://example.com", "admin": "https://admin-v2.example.com"},
    )
    assert production_run.holds("https://api.example.com")


def test_the_most_specific_tested_address_owns_a_target():
    surface = ProductionSurface(
        addresses={"site": "https://example.com", "admin": "https://admin.example.com"},
        tested={"site": "https://stage.example.net", "admin": "https://admin.stage.example.net"},
    )
    assert surface.asset_of("https://admin.stage.example.net/x") == "admin"
    assert surface.counterpart("https://admin.stage.example.net/x") == "https://admin.example.com"


def test_a_single_asset_target_answers_every_target_with_its_one_production_host():
    surface = ProductionSurface(addresses={"app": "https://prod.example.com"}, tested={"app": "https://qa.example.net"})
    assert surface.counterpart("https://qa.example.net/api") == "https://prod.example.com"
    assert surface.counterpart("https://elsewhere.example.org") == "https://prod.example.com"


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
    assert surface.owes_validation("https://stage2.example.com/login")
    assert not surface.owes_validation("https://hooks.stage2.example.net/cb")
    assert surface.counterparts() == ("https://example.com",)

    rows = RecordedCheckResults.from_list([
        {"check_id": "XSS-site", "item": "search", "target": "https://stage2.example.com/q", "status": "vuln"},
        {"check_id": "SIG-hooks", "item": "replay", "target": "https://hooks.stage2.example.net/cb", "status": "vuln"},
    ])
    owed = verdict_queues.queue_candidates(DerivedQueueName.PRODVAL, rows, production=surface)
    assert [candidate.item for candidate in owed] == ["search"]
    source = rows.rows[1]
    answer = check_result_models.production_answer(rows.rows, source, surface)
    assert answer.status == PROD_NOT_VALIDATED
    assert "production runs no 'webhooks'" in answer.reason


def test_a_host_no_tested_asset_owns_is_not_validated_for_its_own_reason():
    """A related host on a multi-asset run has no production counterpart: it is prod-not-validated and says so,
    a different reason from a component production does not run."""
    surface = ProductionSurface(
        addresses={"site": "https://example.com", "admin": "https://admin.example.com"},
        tested={"site": "https://stage.example.net", "admin": "https://admin.stage.example.net"},
    )
    assert not surface.owes_validation("https://sso.other.example.org")
    assert "no asset this run tested owns this host" in surface.unvalidated_reason("https://sso.other.example.org")
    assert surface.unvalidated_reason("https://admin.stage.example.net/x") == ""
    assert surface.unvalidated_reason("https://admin.example.com/x") == ""


def test_a_stand_on_another_port_of_the_production_host_is_not_production():
    surface = ProductionSurface(addresses={"app": "https://app.example.com"}, tested={"app": "https://app.example.com:8443"})
    assert not surface.holds("https://app.example.com:8443/api")
    assert surface.owes_validation("https://app.example.com:8443/api")
    assert surface.holds("https://app.example.com/api")


def test_a_production_run_owns_every_port_and_scheme_of_the_hosts_it_tested():
    """A run that tested an asset at its production address tested production on that host: a finding it
    records on another scheme or port there is a production verdict, not a host nothing owns."""
    surface = ProductionSurface(
        addresses={"site": "https://example.com", "admin": "https://admin.example.com"},
        tested={"site": "https://example.com", "admin": "https://admin.example.com"},
    )
    for target in ("http://admin.example.com/x", "https://admin.example.com:8443/x"):
        assert surface.holds(target)
        assert not surface.owes_validation(target)
        assert surface.unvalidated_reason(target) == ""
