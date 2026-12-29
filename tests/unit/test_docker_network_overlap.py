"""The deploy-time guard that keeps a Docker bridge off a range the host must reach.

The defect it exists for: the daemon took 172.19.0.0/16 for a stack network, the camera wall this
host scans is routed on 172.19.4.0/22, and every packet to a camera entered the bridge instead —
the cameras looked dead rather than refusing. The guard reads the plan, the host's own routes and
the daemon's existing bridges, and the deploy fails naming the collision.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

GUARD = (
    Path(__file__).resolve().parents[2]
    / "deployment" / "roles" / "base" / "files" / "docker_network_overlap.py"
)

# What `ip -4 route show` prints on a host that reaches the corporate network over its uplink and
# carries three Docker bridges, one of which has taken the camera wall's range.
HOST_ROUTES = """\
default via 10.2.40.1 dev eth0 proto dhcp src 10.2.42.7 metric 100
10.2.40.0/22 dev eth0 proto kernel scope link src 10.2.42.7
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
172.18.0.0/16 dev br-11112222 proto kernel scope link src 172.18.0.1
172.19.0.0/16 dev br-a4509e9d06c1 proto kernel scope link src 172.19.0.1
"""

BRIDGES = [
    {"Name": "bridge", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
    {"Name": "dast-triage-tls", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]}},
    {"Name": "dast-gateway-tls", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.19.0.0/16"}]}},
]

CGNAT_PLAN = ["100.64.0.0/11", "100.96.0.1/24", "100.96.1.0/24", "100.96.2.0/24"]
CAMERA_WALL = ["172.19.4.0/22", "172.19.8.0/22", "172.19.12.0/22"]


@pytest.fixture(name="guard")
def _guard(monkeypatch):
    """The guard module, with the host's `ip` and `docker` answered from the constants above."""
    spec = importlib.util.spec_from_file_location("docker_network_overlap", GUARD)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    def answer(argv):
        if argv[:3] == ["ip", "-4", "route"]:
            return HOST_ROUTES
        if argv[:3] == ["docker", "network", "ls"]:
            return " ".join(bridge["Name"] for bridge in BRIDGES)
        if argv[:3] == ["docker", "network", "inspect"]:
            return json.dumps(BRIDGES)
        return ""

    monkeypatch.setattr(module, "_run", answer)
    return module


def _report(guard, planned, reserved):
    return json.loads(
        subprocess_free_main(guard, {"planned": planned, "reserved": reserved})
    )


def subprocess_free_main(guard, plan, capsys=None):
    """Run the guard's own entry point and return what it printed."""
    import contextlib
    import io

    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        assert guard.main(["docker_network_overlap.py", json.dumps(plan)]) == 0
    return captured.getvalue()


def test_an_existing_bridge_that_swallowed_the_camera_wall_is_named(guard):
    """The defect as it stands on an un-migrated host: the deploy must refuse and say which bridge."""
    report = _report(guard, CGNAT_PLAN, CAMERA_WALL)

    overlaps = report["overlaps"]
    assert [entry["claimed_by"] for entry in overlaps] == ["docker network dast-gateway-tls"] * 3
    assert {entry["protects"] for entry in overlaps} == set(CAMERA_WALL)
    assert report["existing_bridges"] == ["172.17.0.0/16", "172.18.0.0/16", "172.19.0.0/16"]


def test_the_cgnat_plan_passes_once_the_bridges_have_moved(guard, monkeypatch):
    """After recreation every bridge sits in the plan's own ranges, and the deploy proceeds."""
    monkeypatch.setattr(
        guard,
        "_run",
        lambda argv: HOST_ROUTES if argv[:3] == ["ip", "-4", "route"] else "",
    )

    assert _report(guard, CGNAT_PLAN, CAMERA_WALL)["overlaps"] == []


def test_a_plan_aimed_at_the_hosts_own_uplink_is_refused_before_anything_is_written(guard):
    """A pool the operator mistyped onto the corporate range is caught from the route table alone."""
    overlaps = _report(guard, ["10.2.40.0/22"], [])["overlaps"]

    assert len(overlaps) == 1
    assert overlaps[0]["claimed_by"] == "this deployment's declared Docker address plan"
    assert overlaps[0]["protected_as"] == "host route via eth0"


def test_a_bridges_own_route_does_not_count_as_a_range_the_host_must_reach(guard):
    """Without this the daemon's own 172.17/16 route would make every pool look like a collision."""
    assert _report(guard, ["172.17.0.0/16"], [])["overlaps"] == []


def test_a_range_the_host_does_not_route_yet_is_still_protected(guard):
    """The case the daemon's own avoidance misses, and the reason the list is declared rather than discovered."""
    overlaps = _report(guard, ["192.168.40.0/22"], ["192.168.40.0/22"])["overlaps"]

    assert [entry["protected_as"] for entry in overlaps] == [
        "declared in dast_docker_reserved_networks"
    ]


def test_a_host_without_docker_reports_no_bridges_rather_than_failing(guard, monkeypatch):
    """`base` runs before Docker is installed; the guard answers for the plan alone."""
    monkeypatch.setattr(guard, "_run", lambda argv: "")

    report = _report(guard, CGNAT_PLAN, CAMERA_WALL)
    assert report == {"overlaps": [], "existing_bridges": []}


def test_an_unreadable_docker_leaves_the_plan_judged(guard, monkeypatch):
    """A daemon that refuses `inspect` must not silently drop the plan's own check."""

    def answer(argv):
        if argv[:3] == ["ip", "-4", "route"]:
            return HOST_ROUTES
        if argv[:3] == ["docker", "network", "ls"]:
            return " ".join(bridge["Name"] for bridge in BRIDGES)
        return "not json"

    monkeypatch.setattr(guard, "_run", answer)

    overlaps = _report(guard, ["10.2.40.0/22"], [])["overlaps"]
    assert [entry["protected_as"] for entry in overlaps] == ["host route via eth0"]


def test_the_guard_runs_as_a_program_the_role_invokes(tmp_path):
    """`ansible.builtin.script` runs the file itself, so the entry point has to work unimported."""
    done = subprocess.run(
        [sys.executable, "-I", str(GUARD), json.dumps({"planned": [], "reserved": []})],
        capture_output=True,
        text=True,
        check=True,
    )

    assert json.loads(done.stdout)["overlaps"] == []
