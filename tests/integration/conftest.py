"""Real applications shared by preparation and model-driven onboarding acceptance."""

import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.models import PreparationSettings


@dataclass(frozen=True)
class ApplicationNetwork:
    transport: ContainerExecutor
    name: str


@pytest.fixture
def application_network():
    configured = os.environ.get("DAST_APPLICATION_TEST_IMAGE") or os.environ.get("DAST_EMAIL_APPLICATION_TEST_IMAGE")
    if not configured or not shutil.which("docker"):
        pytest.skip("requires the real application OCI lane")
    transport = ContainerExecutor(PreparationSettings())
    identity = "dast-application-" + uuid.uuid4().hex
    transport.command("network", "create", "--internal", identity)
    try:
        yield ApplicationNetwork(transport, identity)
    finally:
        containers = transport.command("ps", "--all", "--quiet", "--filter", f"network={identity}").splitlines()
        for container in containers:
            transport.command("rm", "--force", container)
        transport.command("network", "rm", identity)


def _wait_for_application(probe, *, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            probe()
            return
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


@pytest.fixture
def juice_shop(application_network):
    application = os.environ.get("DAST_APPLICATION_TEST_IMAGE", "")
    if not application:
        pytest.skip("requires the real application OCI lane")
    transport, identity = application_network.transport, application_network.name
    transport.command("run", "--detach", "--name", identity, "--network", identity,
                      "--network-alias", "application", "--cap-drop", "ALL", application)
    _wait_for_application(lambda: transport.command(
        "exec", identity, "/nodejs/bin/node", "-e",
        "fetch('http://127.0.0.1:3000/rest/admin/application-version')"
        ".then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))",
    ))
    return identity


@pytest.fixture
def verified_email_application(application_network, tmp_path):
    application = os.environ.get("DAST_EMAIL_APPLICATION_TEST_IMAGE", "")
    mailbox = os.environ.get("DAST_MAILBOX_TEST_IMAGE", "")
    if not application or not mailbox:
        pytest.skip("requires the verified-email application OCI lane")
    transport, network = application_network.transport, application_network.name
    realm = tmp_path / "onboarding-realm.json"
    shutil.copyfile(Path(__file__).parents[1] / "fixtures/preparation/onboarding-realm.json", realm)
    realm.chmod(0o644)
    transport.command("run", "--detach", "--name", network + "-mail", "--network", network,
                      "--network-alias", "mailbox", "--cap-drop", "ALL", mailbox)
    identity = network + "-identity"
    transport.command(
        "run", "--detach", "--name", identity, "--network", network,
        "--network-alias", "application", "--cap-drop", "ALL", "--memory", "2g",
        "--mount", f"type=bind,src={realm},dst=/opt/keycloak/data/import/onboarding-realm.json,readonly",
        application, "start-dev", "--import-realm", "--hostname-strict=false", "--health-enabled=true",
    )
    _wait_for_application(lambda: transport.command(
        "exec", identity, "bash", "-c",
        "exec 3<>/dev/tcp/127.0.0.1/9000; "
        "printf 'GET /health/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3; "
        "read -r status <&3; [[ $status == *' 200 '* ]]",
    ), seconds=180)
    return network
