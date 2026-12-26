"""One job's callback channel: what it gives the check, and what it says when it has nothing to give.

The consequence under test is a verdict. A blind check reads an absent callback as "the target did not call
back"; if the channel was never usable, that same absence means "nothing was tested". Every case here is one
of those two answers being produced correctly, or the separation between two jobs that keeps them apart.

`interactsh-client` is substituted, so no case reaches the network. What is NOT substituted is the module's
own reading of the files the client writes, nor the argv it builds. The examples exercise client file
formats; the argv assertion protects the resume and payload-store contract.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from dastlib import oob as oob_mod
from dastlib.secret_scrub import ProjectRedactor

LABEL = "dagpu8uh4mfssbge69vgcgtnkiz563jzt"
SERVER = "oast.example"
DOMAIN = f"{LABEL}.{SERVER}"
JOB = "row-floor-SSRF-1"


def _interaction(full_id, protocol="dns", body=""):
    return {
        "protocol": protocol,
        "unique-id": full_id.split(".")[-1],
        "full-id": full_id,
        "remote-address": "203.0.113.7",
        "timestamp": "2026-09-10T09:03:00Z",
        "raw-request": body,
    }


def _fake_client(*, registers=False, registers_under="", log="", interactions=(), seen=None):
    """Stand in for `interactsh-client`: write what it writes, record its argv, then look exited.

    `registers` is what makes it a client that came up: the real one writes the payload domain, and only
    the payload domain, to the file `-payload-store-file` names — which is where the channel reads it.
    `registers_under` names a zone other than the one asked for, which is what the real client does when
    it falls back to its own six-domain default.
    """

    class _Process:
        returncode = 0

        def poll(self):
            return 0

        def send_signal(self, _signal):
            return None

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    def popen(argv, stdout=None, stderr=None, text=None):
        del stderr, text
        if seen is not None:
            seen.append(list(argv))
        if stdout is not None:
            stdout.write(log)
            stdout.flush()
        output_path = argv[argv.index("-o") + 1]
        with open(output_path, "w", encoding="utf-8") as handle:
            for row in interactions:
                handle.write(json.dumps(row) + "\n")
        if registers or registers_under:
            payload_path = argv[argv.index("-payload-store-file") + 1]
            with open(payload_path, "w", encoding="utf-8") as handle:
                handle.write(f"{LABEL}.{registers_under}" if registers_under else DOMAIN)
        return _Process()

    return popen


@pytest.fixture
def run(tmp_path):
    runs_dir = tmp_path / "runs"
    (runs_dir / "run-oob").mkdir(parents=True)
    return str(runs_dir), "run-oob"


def _address(run, job_id=JOB):
    return oob_mod.ChannelAddress(*run, job_id)


def test_the_host_is_the_registered_domain_with_nothing_prepended(run):
    """A per-job label in front costs the HTTPS half of the channel.

    A CA issues single-level wildcards only, so the server's `*.<zone>` certificate covers
    `<correlation>.<zone>` and not `<label>.<correlation>.<zone>`. The channel already belongs to one job, so the
    correlation id identifies it without help.
    """
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))

    host = oob_mod.host(_address(run))

    assert host == DOMAIN
    assert host.count(".") == DOMAIN.count(".")


def test_two_jobs_never_share_a_file_or_read_each_others_callbacks(run):
    """The reason the channel is per job: Phase 6 runs several at once, and an interaction is delivered
    once. A shared file would let one job's poll truncate away another's arrived callback."""
    other = "row-floor-XXE-2"
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))
    oob_mod.bind(_address(run, other), popen=_fake_client(registers=True))

    mine = oob_mod.poll(_address(run), seconds=0,
                        popen=_fake_client(interactions=(_interaction(f"row-floor-ssrf-1.{DOMAIN}", "http"),)))
    theirs = oob_mod.poll(_address(run, other), seconds=0,
                          popen=_fake_client(interactions=(_interaction(f"row-floor-xxe-2.{DOMAIN}"),)))

    assert oob_mod.channel_dir(_address(run)) != oob_mod.channel_dir(_address(run, other))
    assert [row["full-id"] for row in mine.rows] == [f"row-floor-ssrf-1.{DOMAIN}"]
    assert [row["full-id"] for row in theirs.rows] == [f"row-floor-xxe-2.{DOMAIN}"]


def test_a_callback_whose_name_carries_an_exfiltration_prefix_is_still_this_jobs_callback(run):
    """`${env:AWS_ACCESS_KEY_ID}.OOB-HOST` is the pattern the reference endorses, so the arriving name
    begins with the exfiltrated value rather than with the job's label. Filtering on the label would
    discard exactly the successful exfil and report `did not call back`."""
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))
    exfil = _interaction(f"akiaiosfodnn7example.row-floor-ssrf-1.{DOMAIN}")

    found = oob_mod.poll(_address(run), seconds=0, popen=_fake_client(interactions=(exfil,)))

    assert [row["full-id"] for row in found.rows] == [exfil["full-id"]]


def test_the_client_is_resumed_from_this_jobs_session_file_and_writes_into_it(run):
    """The design rests on `-sf`: without it each poll registers a fresh correlation and returns nothing,
    which every blind check would read as evidence that the target did not call back.

    The payload-store flags are the other half of the same contract — they are how the domain is read
    back — and every path the client writes has to land inside THIS job's directory.
    """
    seen = []
    oob_mod.bind(_address(run), popen=_fake_client(registers=True, seen=seen))
    oob_mod.poll(_address(run), seconds=0, popen=_fake_client(seen=seen))

    mine = oob_mod.channel_dir(_address(run))
    for argv in seen:
        assert argv[0] == "interactsh-client"
        assert argv[argv.index("-sf") + 1] == oob_mod.session_file(_address(run))
        assert "-json" in argv and "-payload-store" in argv
        assert argv[argv.index("-o") + 1] == mine + "/client.jsonl"
        assert argv[argv.index("-payload-store-file") + 1] == mine + "/client-payload.txt"


def test_the_server_and_its_token_both_reach_the_client(run):
    """A self-hosted server refuses an unauthenticated registration.

    Without the token every job's channel is `unavailable` and every blind check settles
    `inconclusive` — the run looks orderly and tests nothing, which is the failure this module exists
    to remove. The server is here for the same reason: left to the client's config file, an absent
    dotfile silently restores the client's public defaults instead of the configured server.
    """
    seen = []

    oob_mod.bind(_address(run), server=SERVER, token="s3cr3t-shared",
                 popen=_fake_client(registers=True, seen=seen))

    argv = seen[0]
    assert argv[argv.index("-server") + 1] == SERVER
    assert argv[argv.index("-token") + 1] == "s3cr3t-shared"


def test_registration_is_idempotent_so_a_rebuilt_packet_keeps_the_host_its_payloads_carry(run):
    first = oob_mod.bind(_address(run), popen=_fake_client(registers=True))

    def refuse(*_args, **_kwargs):
        raise AssertionError("a bound job must not register again")

    second = oob_mod.bind(_address(run), popen=refuse)

    assert (second.domain, second.bound_at) == (first.domain, first.bound_at)


def test_a_second_poll_does_not_re_record_what_the_first_already_stored(run):
    """The run's interaction file is the evidence a report cites; a duplicate there is a second callback.

    The identity is read off server-set fields only, because the stored copy has been redacted and the
    fresh one has not — a body-inclusive identity would re-append the same interaction every poll.
    """
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))
    arrived = (_interaction(f"row-floor-ssrf-1.{DOMAIN}", "http", "GET /?d=secret-value HTTP/1.1"),)
    redactor = ProjectRedactor((("secret-value", "creds/primary"),), ())

    oob_mod.poll(_address(run), seconds=0, redactor=redactor,
                 popen=_fake_client(interactions=arrived))
    oob_mod.poll(_address(run), seconds=0, redactor=redactor,
                 popen=_fake_client(interactions=arrived))

    stored = Path(oob_mod.interactions_file(_address(run))).read_text().splitlines()
    assert len(stored) == 1


def test_the_raw_capture_does_not_survive_the_merge_that_redacts_it(run):
    """A callback body carries whatever the payload exfiltrated. The client writes it before the redactor
    runs, so leaving that file is a second unredacted copy — in a directory the durable backup pushes."""
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))
    leaked = "GET /?d=hunter2-the-secret HTTP/1.1"

    oob_mod.poll(
        _address(run), seconds=0,
        redactor=ProjectRedactor((("hunter2-the-secret", "creds/primary"),), ()),
        popen=_fake_client(interactions=(_interaction(f"row-floor-ssrf-1.{DOMAIN}", "http", leaked),)))

    directory = Path(oob_mod.channel_dir(_address(run)))
    assert "hunter2-the-secret" not in Path(oob_mod.interactions_file(_address(run))).read_text()
    assert sorted(path.name for path in directory.iterdir()) == [
        "channel.json", "interactions.jsonl"]


def test_a_line_that_cannot_be_parsed_is_counted_rather_than_dropped(run):
    """This function exists to tell "nothing arrived" from "something arrived"; a silent `continue`
    collapses the second into the first, which a check then reads as evidence about the target."""
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))

    # A client killed by the shutdown backstop mid-line is how this arises in practice.
    truncated = _fake_client()

    def cut_off(argv, stdout=None, stderr=None, text=None):
        process = truncated(argv, stdout=stdout, stderr=stderr, text=text)
        with open(argv[argv.index("-o") + 1], "w", encoding="utf-8") as handle:
            # The blank line the client leaves between records is not an unreadable one; counting it
            # would report a callback that never existed.
            handle.write('\n{"protocol": "dns", "full-i')
        return process

    found = oob_mod.poll(_address(run), seconds=0, popen=cut_off)

    assert found.rows == ()
    assert found.unreadable == 1


def test_a_client_that_registered_under_another_zone_is_not_a_working_channel(run):
    """A fallback registration under a different zone is not the configured callback channel.

    A fallback prints a perfectly well-formed payload domain, so a channel that judged the shape alone
    would report `bound`, hand every blind check a host nothing can reach, and turn the whole class into
    `safe`. The zone the run asked for is what makes the difference readable.
    """

    channel = oob_mod.bind(
        _address(run), server=SERVER, popen=_fake_client(registers_under="oast.fun"))

    assert channel.status == "unavailable"
    assert not channel.usable
    with pytest.raises(oob_mod.OobError):
        oob_mod.host(_address(run))


def test_the_server_the_run_asked_for_is_on_the_client_argv(run):
    """Passed on the argv, not left to a config file: an unversioned dotfile in one account's home is
    absent or unreadable on any other host, and the client then silently uses its own defaults."""
    seen = []

    oob_mod.bind(_address(run), server=SERVER, popen=_fake_client(registers=True, seen=seen))

    assert seen[0][seen[0].index("-server") + 1] == SERVER


@pytest.mark.parametrize("printed_before", ["", "x" * 270])
def test_the_reason_a_registration_failed_is_redacted_before_it_is_stored(run, printed_before):
    """`detail` is the one line of the client's own captured output the stored record keeps, and
    `channel.json` reaches the durable backup — so it goes through the write-time scrubber like every
    other captured text. A proxy URL with credentials in it is how this arises."""
    redactor = ProjectRedactor((("hunter2-the-secret", "creds/proxy"),), ())

    channel = oob_mod.bind(
        _address(run), server=SERVER, redactor=redactor,
        popen=_fake_client(log=f"{printed_before}[FTL] proxy https://u:hunter2-the-secret@proxy.example refused\n"))

    assert channel.status == "unavailable"
    assert "hunter2" not in channel.detail, "a secret cut by the length limit is still one"
    assert "hunter2" not in Path(
        oob_mod.channel_file(_address(run))).read_text(encoding="utf-8")


def test_a_run_whose_probe_could_not_register_does_not_retry_once_per_job(run):
    """Registration is one round trip, so a network that did not answer the probe answers no faster
    now — and `bind` waits out its budget inside the dispatcher's single decision loop, with the
    session pool idle. The probe's reason is the answer the run already holds."""
    runs_dir, run_id = run
    oob_mod.probe(runs_dir, run_id, server=SERVER, popen=_fake_client(log="[FTL] no route\n"))

    def refuse(*_args, **_kwargs):
        raise AssertionError("a run whose probe failed must not register per job")

    prepared = oob_mod.callback_for(_address(run), server=SERVER, popen=refuse)

    assert prepared["status"] == "unavailable"
    assert "no route" in prepared["detail"]
    assert prepared["host"] == ""


def test_a_poll_whose_client_cannot_start_refuses_rather_than_reporting_nothing_arrived(run):
    """An unavailable `interactsh-client` cannot establish whether a callback arrived. An empty answer
    there reads as "the target did not call back", which is the false `safe` the channel exists to stop.
    """
    oob_mod.bind(_address(run), popen=_fake_client(registers=True))

    def absent(*_args, **_kwargs):
        raise OSError(2, "No such file or directory: 'interactsh-client'")

    with pytest.raises(oob_mod.OobError, match="could not be started"):
        oob_mod.poll(_address(run), seconds=0, popen=absent)


def test_a_channel_that_never_came_up_refuses_instead_of_answering_empty(run):
    """The refusal is the whole point: an empty answer is what a check would read as `safe`."""
    channel = oob_mod.bind(_address(run), popen=_fake_client(log="[FTL] could not register\n"))

    assert not channel.usable
    assert channel.status == "unavailable"
    with pytest.raises(oob_mod.OobError):
        oob_mod.host(_address(run))
    with pytest.raises(oob_mod.OobError):
        oob_mod.poll(_address(run), seconds=0)


def test_a_job_that_never_registered_is_distinguishable_from_one_whose_channel_failed(run):

    channel = oob_mod.read_channel(_address(run))

    assert channel.status == "unbound"
    assert channel.detail


def test_the_packet_carries_the_callback_host(run):

    prepared = oob_mod.callback_for(_address(run), popen=_fake_client(registers=True))

    assert prepared["status"] == "bound"
    assert prepared["host"] == DOMAIN


def test_a_packet_built_without_a_channel_says_so_rather_than_carrying_an_empty_host(run):

    prepared = oob_mod.callback_for(_address(run), popen=_fake_client(log="[FTL] no\n"))

    assert prepared["status"] == "unavailable"
    assert prepared["host"] == ""
    assert prepared["detail"]


def test_a_job_id_that_could_leave_its_directory_is_refused(run):
    """`row-floor-A/B` used as a path segment would put one job's channel outside its own directory."""

    with pytest.raises(oob_mod.OobError):
        oob_mod.channel_dir(_address(run, "row-floor-A/B"))


def test_a_refusal_is_kept_when_other_commands_of_the_job_reach_the_channel_at_once(run):
    """A lost refusal lets a `safe` stand on a poll that never answered."""
    address = _address(run)
    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda number: oob_mod.record_reach(address, "poll", refused=number == 0), range(64)))

    assert oob_mod.refused(address)
    assert len(json.loads(Path(oob_mod.reached_file(address)).read_text())["reaches"]) == 64


def test_a_damaged_record_of_visits_is_not_read_as_a_job_that_never_needed_its_channel(run):
    address = _address(run)
    oob_mod.record_reach(address, "poll", refused=True)
    record = Path(oob_mod.reached_file(address))
    record.write_text(record.read_text()[:-20])

    with pytest.raises(oob_mod.OobError, match="cannot be read"):
        oob_mod.reached(address)
