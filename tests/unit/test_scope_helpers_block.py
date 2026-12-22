"""The scope-helpers block a check runs: which hosts it lets a check contact, executed as a check runs it."""

import re
import subprocess
from pathlib import Path

import pytest

BLOCK = re.search(
    r"```bash\n(.*?)```",
    (Path(__file__).resolve().parents[2] / ".claude/commands/scope-helpers.md").read_text(encoding="utf-8"),
    re.S,
).group(1)

#: Enough of the Public Suffix List for the names below: two ICANN suffixes and one hosting platform.
SUFFIXES = "// ===BEGIN ICANN DOMAINS===\ncom\ndev\nnet\norg\n// ===END ICANN DOMAINS===\n" \
           "// ===BEGIN PRIVATE DOMAINS===\ngithubusercontent.com\n// ===END PRIVATE DOMAINS===\n"


EXCLUDES = ("*.example.com", "help.example.org", "10.20.0.0/16", "*.partner.org", "127.0.0.1")
#: `dast job excluded_hosts` as the engine answers it: one entry per line.
LIST_EXCLUDES = "printf '%s\\n' " + " ".join(f"'{entry}'" for entry in EXCLUDES)


def _run(tmp_path, body, *, stdin="", excludes_answer=LIST_EXCLUDES, roots=""):
    """Run the block for a job on `admin.example.com`, the engine answering through a stand-in `dast job`."""
    psl = tmp_path / "public_suffix_list.dat"
    psl.write_text(SUFFIXES, encoding="utf-8")
    script = (
        f'dast() {{ case "$2" in work_dir) echo {tmp_path};; target_host) echo admin.example.com;; '
        f"excluded_hosts) {excludes_answer};; esac; }}\n"
        f"PSL={psl}\n"
        'SCOPE_HOSTS="admin.example.com example.com 10.20.0.5"\n'
        f'SCOPE_ROOTS="{roots}"\n'
        f"{{\n{BLOCK}\n}} 1>&2\n"  # the block's own report goes to stderr, so stdout is the helper's answer
        f'. "{tmp_path}/scope.sh" && {body}\n'
    )
    return subprocess.run(["bash", "-c", script], input=stdin, capture_output=True, text=True, check=False)


@pytest.fixture
def helpers(tmp_path):
    def ask(function, host):
        return _run(tmp_path, f'{function} "{host}"').returncode == 0

    return ask


@pytest.mark.parametrize(("host", "admitted"), [
    ("admin.example.com", True),
    ("example.com", True),
    ("10.20.0.5", True),
    ("go.example.com", False),
    ("help.example.org", False),
    ("10.20.9.9", False),
    ("::ffff:10.20.9.9", False),
    ("127.1", False),
])
def test_host_in_scope_admits_the_listed_hosts_and_refuses_an_excluded_one(helpers, host, admitted):
    assert helpers("host_in_scope", host) is admitted


def test_a_name_no_reading_admits_is_refused_with_a_stop_not_a_traceback(tmp_path):
    result = _run(tmp_path, 'host_in_scope "xn--zz.example.net"')
    assert result.returncode != 0
    assert "STOP:" in result.stderr and "Traceback" not in result.stderr


@pytest.mark.parametrize(("domain", "admitted"), [("example.net", True), ("other.net", False), ("partner.org", False)])
def test_a_sweep_is_admitted_only_under_a_root_whose_subdomains_are_not_all_excluded(tmp_path, domain, admitted):
    """`in_scope_domain` admits a registrable domain under a wildcard root, and refuses one whose every
    subdomain the engagement excludes."""
    roots = "*.example.net *.partner.org"
    assert (_run(tmp_path, f'in_scope_domain "{domain}"', roots=roots).returncode == 0) is admitted


def test_the_block_stops_when_the_engine_cannot_list_the_exclusions(tmp_path):
    """An exclusion list that silently came back empty would admit every excluded host."""
    result = _run(tmp_path, 'host_in_scope go.example.com', excludes_answer="return 4")
    assert result.returncode != 0
    assert "could not list this engagement's exclusions" in result.stderr
    assert not (tmp_path / "scope.sh").exists()


#: Names a check meets, spelled every way a reader could disagree on.
_VECTOR = ("admin.example.com", "go.example.com", "a.b.example.com", "example.com", "help.example.org",
           "HELP.example.org", "x.help.example.org", "www.partner.org", "partner.org", "news.example.org",
           "xn--bcher-kva.example.com", "bücher.example.com")


@pytest.mark.parametrize("host", _VECTOR)
def test_the_per_host_rule_answers_as_the_engines_exclusion_rule(tmp_path, host):
    """`host_in_scope` decides one host at a time inside a check, where a call to the engine per candidate would
    cost a sweep minutes; it has to answer exactly as the engine's rule (`host_scope.excluded`), which every
    list filter and crawler pattern uses. With roots covering every name, a host is admitted exactly when it is
    listed or the engine excludes nothing for it."""
    from dastlib.domain import host_scope

    listed = ("admin.example.com", "example.com", "10.20.0.5")
    engine_admits = not host_scope.excluded(host, EXCLUDES, in_scope=listed)
    roots = "*.example.com *.example.org *.partner.org example.com example.org partner.org"
    corpus_admits = _run(tmp_path, f'host_in_scope "{host}"', roots=roots).returncode == 0
    assert corpus_admits is engine_admits
