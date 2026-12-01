"""Which revision marker `deploy release` reads off an ad-hoc `slurp`, and which host replies count.

A reply wrongly read as unsuccessful reports "no marker", which skips the release's drift refusal and
lets an older tree land over a newer one; one wrongly read as successful reports a failure as a marker.
"""

import pytest

from tests.conftest import REPO_ROOT, load_script

ansible_result = load_script(REPO_ROOT / "deployment" / "ansible_result.py", "ansible_result")

#: What the minimal callback prints for one host, after a warning line, as `ansible … -m slurp` does.
_REPLY = """[WARNING]: Platform linux on host gateway.example is using the discovered Python interpreter
gateway.example | {status} => {{
    "ansible_facts": {{
        "discovered_interpreter_python": "/usr/bin/python3"
    }},
    "changed": false,
    {body}
}}
"""
_MARKER = '"content": "YWJjMTIzCg==",\n    "encoding": "base64",\n    "source": "/opt/dast/REVISION"'
_MISSING = '"msg": "file not found: /opt/dast/REVISION"'


@pytest.mark.parametrize("status", ["SUCCESS", "CHANGED"])
def test_a_host_whose_slurp_ran_answers_its_marker(status):
    stdout = _REPLY.format(status=status, body=_MARKER)

    [host] = ansible_result.parse_adhoc_output(stdout)

    assert (host.host, host.ok) == ("gateway.example", True)
    assert ansible_result.slurped_content(stdout) == "YWJjMTIzCg=="


@pytest.mark.parametrize("status", ["FAILED!", "UNREACHABLE!"])
def test_a_host_whose_slurp_failed_answers_no_marker(status):
    stdout = _REPLY.format(status=status, body=_MISSING)

    [host] = ansible_result.parse_adhoc_output(stdout)

    assert (host.status, host.ok) == (status, False)
    assert ansible_result.slurped_content(stdout) is None
