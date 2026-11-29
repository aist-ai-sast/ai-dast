"""Staging a payload file on the relay: where it may write, and where it may not.

The confinement cases are the point. A staged path that escapes its run/job prefix overwrites the
relay's own index or another run's evidence, and the relay is a long-lived host shared by every run —
so the damage outlives the job that caused it and is invisible to the run that suffers it.
"""

import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote

import pytest
from dastlib import oob as oob_mod

TRANSPORT = {"host": "relay.invalid", "user": "svc", "key": "/dev/null", "root": "/srv/www"}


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

    url = oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload),
                        server="cb.example.com", transport=TRANSPORT, runner=runner)

    assert url == "https://cb.example.com/s/run-7/job-3/xxe.dtd"
    assert sent[-1][-1] == "svc@relay.invalid:/srv/www/run-7/job-3/xxe.dtd"


def test_stage_uses_the_name_it_is_given(tmp_path):
    payload = tmp_path / "local-name.bin"
    payload.write_text("x")
    _, runner = _capture()

    url = oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), name="jwks.json",
                        server="cb.example.com", transport=TRANSPORT, runner=runner)

    assert url.endswith("/s/run-7/job-3/jwks.json")


@pytest.mark.parametrize("name", ["payload+variant.dtd", "данные.dtd", "artifact@2.jar", "100%.txt"])
def test_stage_preserves_non_shell_names_in_the_served_url(tmp_path, name):
    payload = tmp_path / "payload"
    payload.write_text("evidence")
    _, runner = _capture()
    url = oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), name=name,
                        server="cb.example.com", transport=TRANSPORT, runner=runner)
    assert unquote(url).endswith("/" + name)


@pytest.mark.parametrize("name", ["../../index.html", "/etc/passwd", "..", "a/b", "-rf",
                                  "a;id", "$(id)", "a b", "a`id`", "a|id"])
def test_a_name_that_leaves_the_prefix_is_refused_and_nothing_is_sent(tmp_path, name):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), name=name,
                      server="cb.example.com", transport=TRANSPORT, runner=runner)

    assert sent == []


@pytest.mark.parametrize("run_id", ["../other-run", "..", "/srv"])
def test_a_run_id_that_leaves_the_root_is_refused(tmp_path, run_id):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(str(tmp_path), run_id, "job-3", file_path=str(payload),
                      server="cb.example.com", transport=TRANSPORT, runner=runner)

    assert sent == []


def test_staging_without_a_callback_zone_is_refused(tmp_path):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    _, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), server="",
                      transport=TRANSPORT, runner=runner)


def test_an_undeclared_transport_refuses_instead_of_reporting_success(tmp_path):
    payload = tmp_path / "p.dtd"
    payload.write_text("x")
    _, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload),
                      server="cb.example.com", transport={}, runner=runner)


@pytest.mark.parametrize("run_id", ["..", "../..", "/"])
def test_cleanup_refuses_a_run_id_that_would_widen_the_removal(tmp_path, run_id):
    sent, runner = _capture()

    with pytest.raises(oob_mod.OobError):
        oob_mod.unstage_run(str(tmp_path), run_id, transport=TRANSPORT, runner=runner)

    assert sent == []


def local_remote(argv, what):
    if argv[0] == "scp":
        shutil.copyfile(argv[-2], argv[-1].split(":", 1)[1])
        return ""
    return subprocess.check_output(shlex.split(argv[-1]), text=True)


@pytest.mark.parametrize("shared_content", [b"owned", b"replacement"])
def test_cleanup_shared_owners_release_independently(tmp_path, shared_content):
    root = tmp_path / "relay"
    transport = dict(TRANSPORT, root=str(root))
    payload = tmp_path / "Payload.class"
    payload.write_bytes(b"owned")
    for shared in (False, True):
        oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), shared=shared,
                      server="cb.example.com", transport=transport, runner=local_remote)
    payload.write_bytes(shared_content)
    oob_mod.stage(str(tmp_path), "run-8", "job-4", file_path=str(payload), shared=True,
                  server="cb.example.com", transport=transport, runner=local_remote)

    remaining = oob_mod.unstage_run(str(tmp_path), "run-7", transport=transport, runner=local_remote)
    assert not (root / "run-7/job-3/Payload.class").exists()
    assert (root / "jndi/Payload.class").read_bytes() == shared_content
    assert bool(remaining) == (shared_content == b"owned")
    assert not oob_mod.unstage_run(str(tmp_path), "run-8", transport=transport, runner=local_remote)
    assert not (root / "jndi/Payload.class").exists()


def test_shared_restage_and_cleanup_of_single_owner(tmp_path):
    transport = dict(TRANSPORT, root=str(tmp_path / "relay"))
    payload = tmp_path / "Payload.class"
    for content in (b"one", b"one", b"two"):
        payload.write_bytes(content)
        oob_mod.stage(str(tmp_path), "run-7", "job-3", file_path=str(payload), shared=True,
                      server="cb.example.com", transport=transport, runner=local_remote)
        assert (tmp_path / "relay/jndi/Payload.class").stat().st_nlink == 2
    public = tmp_path / "relay/jndi/Payload.class"
    assert public.read_bytes() == b"two"
    assert public.stat().st_nlink == 2
    assert not oob_mod.unstage_run(str(tmp_path), "run-7", transport=transport, runner=local_remote)
    assert not public.exists()
    assert not oob_mod.unstage_run(str(tmp_path), "run-7", transport=transport, runner=local_remote)


def test_concurrent_shared_owners_keep_file_until_last_release(tmp_path):
    transport = dict(TRANSPORT, root=str(tmp_path / "relay"))
    payload = tmp_path / "marker.txt"
    payload.write_text("shared marker")

    def stage(run):
        oob_mod.stage(str(tmp_path), run, "job", file_path=str(payload), shared=True,
                      server="cb.example.com", transport=transport, runner=local_remote)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(stage, ["run-1", "run-2", "run-3", "run-4"]))
    public = tmp_path / "relay/jndi/marker.txt"
    assert public.stat().st_nlink == 5
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda run: oob_mod.unstage_run(
            str(tmp_path), run, transport=transport, runner=local_remote),
            ["run-1", "run-2", "run-3"]))
    assert all("other staging owners" in result for result in results)
    assert public.read_text() == "shared marker"
    assert not oob_mod.unstage_run(str(tmp_path), "run-4", transport=transport, runner=local_remote)
    assert not public.exists()
