"""Staging a payload file on the relay: where it may write, and where it may not.

The confinement cases are the point. A staged path that escapes its run/job prefix overwrites the
relay's own index or another run's evidence, and the relay is a long-lived host shared by every run —
so the damage outlives the job that caused it and is invisible to the run that suffers it.
"""

import json
import shlex
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote

import pytest
from dastlib import oob as oob_mod
from dastlib.org_config import RelayTransport, StageTransportInvalid, stage_transport

TRANSPORT = RelayTransport(host="relay.invalid", user="svc", key="/dev/null", root="/srv/www")


def _capture():
    """A transport that records the argv it was handed instead of reaching a host."""
    sent = []

    def runner(argv, what):
        sent.append(argv)
        return ""

    return sent, runner


def test_stage_serves_the_file_under_the_run_and_job_prefix(tmp_path):
    payload = tmp_path / "xxe.dtd"
    payload.write_text("<!ENTITY % x SYSTEM 'file:///etc/hostname'>")
    sent, runner = _capture()

    url = oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="cb.example.com", runner=runner),
                        oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload)

    assert url == "https://cb.example.com/s/run-7/job-3/xxe.dtd"
    assert sent[-1][-1] == "svc@relay.invalid:/srv/www/run-7/job-3/xxe.dtd"


def test_stage_uses_the_name_it_is_given(tmp_path):
    payload = tmp_path / "local-name.bin"
    payload.write_text("x")
    _, runner = _capture()

    url = oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="cb.example.com", runner=runner),
                        oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload, name="jwks.json")

    assert url.endswith("/s/run-7/job-3/jwks.json")


@pytest.mark.parametrize("name", ["payload+variant.dtd", "данные.dtd", "artifact@2.jar", "100%.txt"])
def test_stage_preserves_non_shell_names_in_the_served_url(tmp_path, name):
    payload = tmp_path / "payload"
    payload.write_text("evidence")
    _, runner = _capture()
    url = oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="cb.example.com", runner=runner),
                        oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload, name=name)
    assert unquote(url).endswith("/" + name)


@pytest.mark.parametrize("name", ["../../index.html", "/etc/passwd", "..", "a/b", "-rf",
                                  "a;id", "$(id)", "a b", "a`id`", "a|id"])
def test_a_name_that_leaves_the_prefix_is_refused_and_nothing_is_sent(tmp_path, name):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="cb.example.com", runner=runner),
                      oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload, name=name)

    assert sent == []


@pytest.mark.parametrize("run_id", ["../other-run", "..", "/srv"])
def test_a_run_id_that_leaves_the_root_is_refused(tmp_path, run_id):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="cb.example.com", runner=runner),
                      oob_mod.ChannelAddress(str(tmp_path), run_id, "job-3"), payload)

    assert sent == []


def test_staging_without_a_callback_zone_is_refused(tmp_path):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    _, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(oob_mod.relay_for(TRANSPORT, zone="", runner=runner),
                      oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload)


def test_an_undeclared_transport_refuses_instead_of_reporting_success(tmp_path):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    _, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(oob_mod.relay_for(None, zone="cb.example.com", runner=runner),
                      oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload)


@pytest.mark.parametrize("run_id", ["..", "../..", "/"])
def test_cleanup_refuses_a_run_id_that_would_widen_the_removal(tmp_path, run_id):
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.unstage_run(oob_mod.relay_for(TRANSPORT, runner=runner), str(tmp_path), run_id)

    assert sent == []


def local_remote(argv, what):
    if argv[0] == "scp":
        shutil.copyfile(argv[-2], argv[-1].split(":", 1)[1])
        return ""
    finished = subprocess.run(shlex.split(argv[-1]), capture_output=True, text=True)
    if finished.returncode:
        raise oob_mod.OobError(finished.stderr.strip())
    return finished.stdout


@pytest.mark.parametrize("shared_content", [b"owned", b"replacement"])
def test_cleanup_shared_owners_release_independently(tmp_path, shared_content):
    root = tmp_path / "relay"
    transport = TRANSPORT.model_copy(update=dict(root=str(root)))
    payload = tmp_path / "Payload.class"
    payload.write_bytes(b"owned")
    for shared in (False, True):
        oob_mod.stage(oob_mod.relay_for(transport, zone="cb.example.com", runner=local_remote),
                      oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload, shared=shared)
    payload.write_bytes(shared_content)
    oob_mod.stage(oob_mod.relay_for(transport, zone="cb.example.com", runner=local_remote),
                  oob_mod.ChannelAddress(str(tmp_path), "run-8", "job-4"), payload, shared=True)

    remaining = oob_mod.unstage_run(oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), "run-7")
    assert not (root / "run-7/job-3/Payload.class").exists()
    assert (root / "jndi/Payload.class").read_bytes() == shared_content
    assert bool(remaining) == (shared_content == b"owned")
    assert not oob_mod.unstage_run(oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), "run-8")
    assert not (root / "jndi/Payload.class").exists()


def test_shared_restage_and_cleanup_of_single_owner(tmp_path):
    transport = TRANSPORT.model_copy(update=dict(root=str(tmp_path / "relay")))
    payload = tmp_path / "Payload.class"
    for content in (b"one", b"one", b"two"):
        payload.write_bytes(content)
        oob_mod.stage(oob_mod.relay_for(transport, zone="cb.example.com", runner=local_remote),
                      oob_mod.ChannelAddress(str(tmp_path), "run-7", "job-3"), payload, shared=True)
        assert (tmp_path / "relay/jndi/Payload.class").stat().st_nlink == 2
    public = tmp_path / "relay/jndi/Payload.class"
    assert public.read_bytes() == b"two"
    assert public.stat().st_nlink == 2
    assert not oob_mod.unstage_run(oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), "run-7")
    assert not public.exists()
    assert not oob_mod.unstage_run(oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), "run-7")


def test_concurrent_shared_owners_keep_file_until_last_release(tmp_path):
    transport = TRANSPORT.model_copy(update=dict(root=str(tmp_path / "relay")))
    payload = tmp_path / "marker.txt"
    payload.write_text("shared marker")

    def stage(run):
        oob_mod.stage(oob_mod.relay_for(transport, zone="cb.example.com", runner=local_remote),
                      oob_mod.ChannelAddress(str(tmp_path), run, "job"), payload, shared=True)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(stage, ["run-1", "run-2", "run-3", "run-4"]))
    public = tmp_path / "relay/jndi/marker.txt"
    assert public.stat().st_nlink == 5
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda run: oob_mod.unstage_run(
            oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), run),
            ["run-1", "run-2", "run-3"]))
    assert all("other staging owners" in result for result in results)
    assert public.read_text() == "shared marker"
    assert not oob_mod.unstage_run(oob_mod.relay_for(transport, runner=local_remote), str(tmp_path), "run-4")
    assert not public.exists()


def test_the_staging_check_accepts_only_a_root_a_staged_file_could_be_written_to(tmp_path):
    def reach(root):
        transport = TRANSPORT.model_copy(update=dict(root=str(root)))
        oob_mod.verify_staging(oob_mod.relay_for(transport, runner=local_remote))

    served = tmp_path / "served root"
    served.mkdir()
    reach(served)
    for unusable in (tmp_path / "absent", "/proc/sys"):
        with pytest.raises(oob_mod.OobError, match="not a directory it may write"):
            reach(unusable)


def test_a_key_this_account_cannot_read_is_named_instead_of_asking_the_relay(tmp_path):
    sent, runner = _capture()
    absent = str(tmp_path / "absent-key")

    with pytest.raises(oob_mod.OobError, match="absent-key"):
        oob_mod.verify_staging(oob_mod.relay_for(TRANSPORT.model_copy(update=dict(key=absent)), runner=runner))

    assert sent == []


def test_a_relay_entry_without_a_served_root_is_refused_when_it_is_read(tmp_path):
    store = tmp_path / "creds.json"
    store.write_text(json.dumps({"relay": {"host": "relay.invalid", "user": "svc", "key": "/dev/null"}}))
    store.chmod(0o600)

    with pytest.raises(StageTransportInvalid, match="root"):
        stage_transport({"oob": {"stage_ref": "relay"}, "creds_path": str(store)})


def test_a_ledger_cut_short_is_refused_rather_than_read_as_nothing_staged(tmp_path):
    """Read as empty, it would leave the served files behind and report the cleanup done."""
    payload = tmp_path / "payload"
    payload.write_text("payload")
    transport = TRANSPORT.model_copy(update=dict(root=str(tmp_path / "relay")))
    relay = oob_mod.relay_for(transport, zone="cb.example.test", runner=local_remote)
    address = oob_mod.ChannelAddress(str(tmp_path), "run-5", "job-1")
    oob_mod.stage(relay, address, payload)
    ledger = Path(oob_mod.staged_file(address))
    ledger.write_text(ledger.read_text()[:-20])

    with pytest.raises(oob_mod.OobError, match="cannot be read"):
        oob_mod.unstage_run(relay, str(tmp_path), "run-5")
    with pytest.raises(oob_mod.OobError, match="cannot be read"):
        oob_mod.stage(relay, address, payload, name="second")
    assert not list((tmp_path / "relay").rglob("second*"))


def test_files_one_job_stages_at_once_are_all_recorded_for_cleanup(tmp_path):
    payload = tmp_path / "payload"
    payload.write_text("payload")
    names = [f"part-{number}" for number in range(8)]
    all_uploading = threading.Barrier(len(names), timeout=30)

    def held_until_all_upload(argv, what):
        if argv[0] == "scp":
            all_uploading.wait()
        return local_remote(argv, what)

    transport = TRANSPORT.model_copy(update=dict(root=str(tmp_path / "relay")))
    relay = oob_mod.relay_for(transport, zone="cb.example.test", runner=held_until_all_upload)
    address = oob_mod.ChannelAddress(str(tmp_path), "run-5", "job-1")
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        list(pool.map(lambda name: oob_mod.stage(relay, address, payload, name=name), names))

    assert not oob_mod.unstage_run(relay, str(tmp_path), "run-5")
    assert not list((tmp_path / "relay").rglob("part-*"))
