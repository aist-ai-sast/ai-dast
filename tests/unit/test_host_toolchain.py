import pytest
from dastlib.domain.agent_execution_models import AgentToolGrowthArtifact
from dastlib.run import host_toolchain


def test_a_job_s_package_request_becomes_the_one_privileged_argv_or_is_refused():
    """A confined session cannot install anything, so a job names the packages it needs and the runner
    installs them between attempts. The request is attacker-adjacent input — an agent composes it from what a
    failing command said — so exactly one argv shape leaves this module, and anything that is not a short list
    of Debian package names is refused here rather than reaching apt with a flag or a path in it.

    The argv is spawned through `systemd-run`: the runner unit's `ProtectSystem=full` keeps `/usr` read-only
    for every process in the unit, root included, so an install run directly in the runner fails and the job
    re-fails on the same gap. Deployment sudoers permits this exact word sequence and no other.
    """
    assert host_toolchain.normalized_apt_command(["jq", "libxml2-utils"]) == (
        "sudo", "/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet",
        "/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=-1",
        "install", "-y", "--", "jq", "libxml2-utils",
    )
    assert host_toolchain.requested_packages({"host_packages": ["jq"]}) == ("jq",)
    # A failure that asks for nothing is the ordinary case, and says so rather than raising.
    assert host_toolchain.requested_packages({"outcome": "failed"}) == ()

    for invalid in ([], ["jq;id"], ["-o"], ["pkg=1"], ["../../tmp/pkg"], "jq",
                    ["p"] * (host_toolchain.MAX_PACKAGES + 1)):
        with pytest.raises(ValueError):
            host_toolchain.normalized_apt_command(invalid)
        with pytest.raises(ValueError):
            host_toolchain.requested_packages({"host_packages": invalid})


def test_closing_turns_every_tool_observation_into_an_operator_estate_decision(tmp_path):
    estate = tmp_path / "deployment" / "roles" / "apt_tools" / "vars"
    estate.mkdir(parents=True)
    (estate / "main.yml").write_text(
        "apt_tools_apt_security_tools:\n  - jq=1.7-1\n",
        encoding="utf-8",
    )
    rows = [{
        "run_id": "run-1",
        "job_id": "check-1",
        "tools": [
            {
                "binary": "jq", "package": "jq", "package_version": "1.6-1",
                "installer": "apt", "outcome": "installed", "needed_for": "parse JSON",
                "evidence_seqs": [1],
            },
            {
                "binary": "yq", "package": "yq", "package_version": "",
                "installer": "apt", "outcome": "named-not-supplied", "needed_for": "parse YAML",
                "evidence_seqs": [1],
            },
            {
                "binary": "custom", "package": "Custom Tool", "package_version": "",
                "installer": "apt", "outcome": "installed", "needed_for": "inspect target",
                "evidence_seqs": [1],
            },
        ],
    }]

    assessed = host_toolchain.assess_tool_growth(
        str(tmp_path), [AgentToolGrowthArtifact.model_validate(row) for row in rows]
    )

    assert [(row.binary, row.disposition, row.proposal) for row in assessed] == [
        ("jq", "already-pinned", "jq=1.7-1"),
        ("yq", "propose", "yq"),
        ("custom", "dropped", ""),
    ]
    assert "observed version is 1.6-1" in assessed[0].reason
