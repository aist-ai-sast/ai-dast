"""Exercise the relay's database cleanup, tmpfiles rules and logrotate rules."""

import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

import jinja2
import pytest

ROLE = Path(__file__).resolve().parents[2] / "deployment/roles/oob_relay"


def render(name, **values):
    environment = jinja2.Environment(loader=jinja2.FileSystemLoader(ROLE / "templates"))
    environment.filters["to_json"] = json.dumps
    return environment.get_template(name).render(oob_relay_retention_days=90, **values)


def test_expiry_removes_old_capture_rows_only(tmp_path):
    module_path = Path(__file__).resolve().parents[2] / "deployment/roles/oob_relay/files/oob_retention.py"
    spec = importlib.util.spec_from_file_location("oob_retention", module_path)
    retention = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(retention)
    www, responder, interactions = (tmp_path / name for name in ("www", "responder", "interactions"))
    for directory in (www, responder / "logs", interactions):
        directory.mkdir(parents=True)
    old = time.time() - 91 * 86400
    for directory in (www, responder / "logs", interactions):
        for name in ("old", "fresh"):
            (directory / name).write_text(name)
        os.utime(directory / "old", (old, old))
    (www / "external").symlink_to(interactions, target_is_directory=True)
    with sqlite3.connect(responder / "Responder.db") as db:
        db.execute("CREATE TABLE responder(timestamp TEXT, user TEXT)")
        db.execute("INSERT INTO responder VALUES (datetime('now', '-91 days'), 'old')")
        db.execute("INSERT INTO responder VALUES (datetime('now'), 'fresh')")

    retention.expire(str(responder), 90)

    for directory in (www, responder / "logs"):
        assert (directory / "old").read_text() == "old"
        assert (directory / "fresh").read_text() == "fresh"
    assert (interactions / "old").read_text() == "old"
    assert (www / "external").is_symlink()
    with sqlite3.connect(responder / "Responder.db") as db:
        assert db.execute("SELECT user FROM responder").fetchall() == [("fresh",)]


@pytest.mark.skipif(
    shutil.which("systemd-tmpfiles") is None,
    reason="systemd-tmpfiles is a Linux deployment boundary",
)
def test_tmpfiles_expires_old_payload_even_if_recently_read(tmp_path):
    www = tmp_path / "www"
    www.mkdir()
    old = time.time() - 91 * 86400
    for name in ("old", "fresh"):
        (www / name).write_text(name)
    os.utime(www / "old", (time.time(), old))
    owner = www / "run/job/.oob-shared/old"
    owner.parent.mkdir(parents=True)
    os.link(www / "old", owner)
    outside = tmp_path / "interactions"
    outside.mkdir()
    (outside / "old").write_text("keep")
    os.utime(outside / "old", (old, old))
    (www / "external").symlink_to(outside, target_is_directory=True)
    config = tmp_path / "payloads.conf"
    config.write_text(render("oob-payloads.tmpfiles.j2", oob_relay_install_dir=str(tmp_path)))
    subprocess.run(["systemd-tmpfiles", "--clean", str(config)], check=True)
    assert not (www / "old").exists()
    assert not owner.exists()
    assert (www / "fresh").read_text() == "fresh"
    assert (outside / "old").read_text() == "keep"


@pytest.mark.skipif(
    not Path("/usr/sbin/logrotate").is_file(),
    reason="logrotate is a Linux deployment boundary",
)
def test_logrotate_reopens_no_handles_and_removes_expired_rotations(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    current = logs / "capture.txt"
    current.write_text("capture")
    expired = logs / "capture.txt.2.gz"
    expired.write_bytes(b"expired")
    old = time.time() - 91 * 86400
    os.utime(expired, (old, old))
    config = tmp_path / "rotation.conf"
    config.write_text(render("oob-ntlm.logrotate.j2", oob_relay_ntlm_dir=str(tmp_path)))
    config.chmod(0o644)
    with current.open("a") as writer:
        subprocess.run(["/usr/sbin/logrotate", "--force", "--state", str(tmp_path / "state"), str(config)], check=True)
        writer.write("new capture")
    assert current.read_text() == "new capture"
    assert (logs / "capture.txt.1").read_text() == "capture"
    assert not expired.exists()
