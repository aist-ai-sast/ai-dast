import pytest
from dastlib.cli import registry as cli_registry_mod


def test_state_set_takes_only_a_phase_the_contract_has(isolated_dast):
    """`--phase` was a free string, so a renamed or misspelled phase was a run the engine accepted and
    `audit` passed (`A61`). The operator's decision was that it fails where it is set, not at audit.

    `7b` is asserted explicitly because it is the one phase whose name is not a bare integer, and a
    vocabulary derived by counting phases instead of reading their names would drop it.
    """
    parser = cli_registry_mod.build_parser()
    run_id = "2026-06-24_local_deep_adminui"

    assert parser.parse_args(["state-set", run_id, "--phase", "7b"]).phase == "7b"
    for rejected in ("10", "seven", "7B", "phase-7", ""):
        with pytest.raises(SystemExit):
            parser.parse_args(["state-set", run_id, "--phase", rejected])


def test_check_refuses_a_verdict_missing_a_required_identity_or_status(isolated_dast):
    """The CLI guards that a recorded verdict carries target, item, registered check id and real status.

    `RecordedCheckResult` used to be the second one — its `target`/`item`/`status` were required — and they are
    blank-defaulted now, because a required field makes reading an artifact raise. So this is where it lives, and
    it matters more than a parser check usually would: `A144` records that a blank status is audited as if it
    carried a verdict and counted in the coverage total, and `--status`'s `choices` is what keeps the engine's own
    write path from minting one.
    """
    parser = cli_registry_mod.build_parser()

    complete = parser.parse_args([
        "check", "--target", "orbit-backend", "--item", "Header trust", "--status", "safe",
        "--check-id", "AUTH-1",
    ])
    assert (complete.target, complete.item, complete.status, complete.check_id) == (
        "orbit-backend", "Header trust", "safe", "AUTH-1")

    for incomplete in (
        ["check"],
        ["check", "--item", "Header trust", "--status", "safe", "--check-id", "AUTH-1"],
        ["check", "--target", "orbit-backend", "--status", "safe", "--check-id", "AUTH-1"],
        ["check", "--target", "orbit-backend", "--item", "Header trust", "--check-id", "AUTH-1"],
        ["check", "--target", "orbit-backend", "--item", "Header trust", "--status", "safe"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(incomplete)

    for rejected_status in ("", "VULN", "unverified", "probably-vuln"):
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["check", "--target", "orbit-backend", "--item", "Header trust", "--status", rejected_status,
                 "--check-id", "AUTH-1"]
            )


def test_a_refusal_names_what_was_wrong_rather_than_the_whole_catalogue(isolated_dast, capsys):
    """Two refusals a run's agents meet, and each has to answer a different question.

    An unknown subcommand needs only to be named: argparse's own answer lists every command the CLI has,
    which is 1,700 characters of context spent on a typo. An unknown FLAG value needs the opposite — the
    allowed values are what makes the refusal self-correcting, and a run that received the subcommand
    wording instead would learn neither what was wrong nor what to pass.
    """
    parser = cli_registry_mod.build_parser()
    run_id = "2026-06-24_local_deep_adminui"

    with pytest.raises(SystemExit):
        parser.parse_args(["no-such-command", run_id])
    unknown_command = capsys.readouterr().err
    with pytest.raises(SystemExit):
        parser.parse_args(["plan-rows", run_id, "--section", "floor", "--status", "nope"])
    unknown_status = capsys.readouterr().err

    assert "unknown subcommand" in unknown_command
    assert "plan-rows" not in unknown_command
    assert "--status" in unknown_status and "pending" in unknown_status
    assert "unknown subcommand" not in unknown_status
