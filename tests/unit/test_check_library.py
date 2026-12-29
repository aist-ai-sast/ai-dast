"""Several instances and one person changing the same library of checks, each through a real repository."""

import subprocess
from pathlib import Path

import pytest
from dastlib.org_config import LibrarySettings
from dastlib.run.check_library import CheckLibrary, Moved, Published, Revision
from dastlib.workflow import check_namespace

GROWTH_BRANCH = "growth"
CHECK = "".join(f"line {number}\n" for number in range(1, 21))


def _git(directory, *arguments):
    identity = ["-c", "user.name=Operator", "-c", "user.email=operator@example.test"]
    return subprocess.run(["git", *identity, *arguments], cwd=directory, check=True, capture_output=True,
                          text=True).stdout


@pytest.fixture
def world(tmp_path):
    """The library's remote, a person's clone of it, and a way to set up one more instance."""
    remote = tmp_path / "library.git"
    _git(tmp_path, "init", "--quiet", "--bare", "--initial-branch=main", str(remote))
    person = tmp_path / "person"
    _git(tmp_path, "clone", "--quiet", str(remote), str(person))
    _git(person, "checkout", "--quiet", "-B", "main")
    for name in ("ssrf.md", "xss.md"):
        (person / name).write_text(CHECK)
    _git(person, "add", ".")
    _git(person, "commit", "--quiet", "-m", "checks")
    _git(person, "push", "--quiet", "origin", "main")
    credentials = tmp_path / "credentials.json"
    credentials.write_text('{"checks-publisher": {"secret": "unused by a local remote"}}')

    settings = LibrarySettings(accepted_branch="main", growth_branch=GROWTH_BRANCH, author_name="Growth",
                               author_email="growth@example.test", credential_ref="checks-publisher")

    def instance(name):
        _git(tmp_path, "clone", "--quiet", str(remote), str(tmp_path / name))
        return CheckLibrary(str(tmp_path / name), settings, str(credentials))

    return remote, person, instance


def _on_growth(remote, path):
    return _git(remote, "show", f"{GROWTH_BRANCH}:{path}")


def _edited(library, path, old, new):
    start = library.revision(library.head(), path)
    assert old in start.text
    return Revision(start.text.replace(old, new), start.base)


def _person_edits(person, path, old, new):
    _git(person, "fetch", "--quiet")
    text = (person / path).read_text()
    (person / path).write_text(text.replace(old, new))
    _git(person, "commit", "--quiet", "-am", "by hand")
    _git(person, "push", "--quiet", "origin", "main")


def test_two_instances_changing_different_checks_both_publish(world):
    remote, _person, instance = world
    one, two = instance("one"), instance("two")
    first, second = _edited(one, "ssrf.md", "line 3\n", "from one\n"), _edited(two, "xss.md", "line 3\n", "from two\n")

    assert isinstance(one.publish({"ssrf.md": first}, "one"), Published)
    assert isinstance(two.publish({"xss.md": second}, "two"), Published)

    assert "from one\n" in _on_growth(remote, "ssrf.md")
    assert "from two\n" in _on_growth(remote, "xss.md")


def test_changes_to_different_places_of_one_check_come_back_combined_for_another_reading(world):
    remote, _person, instance = world
    one, two = instance("one"), instance("two")
    first = _edited(one, "ssrf.md", "line 3\n", "from one\n")
    second = _edited(two, "ssrf.md", "line 18\n", "from two\n")
    one.publish({"ssrf.md": first}, "one")

    moved = two.publish({"ssrf.md": second}, "two")

    assert isinstance(moved, Moved)
    combined = moved.bodies["ssrf.md"]
    assert "from two" not in _on_growth(remote, "ssrf.md")
    assert not combined.conflicted
    assert "from one\n" in combined.text and "from two\n" in combined.text
    assert isinstance(two.publish({"ssrf.md": combined}, "two"), Published)
    assert _on_growth(remote, "ssrf.md") == combined.text


def test_changes_to_the_same_lines_come_back_marked_with_both_texts(world):
    remote, _person, instance = world
    one, two = instance("one"), instance("two")
    first, second = _edited(one, "ssrf.md", "line 3\n", "from one\n"), _edited(two, "ssrf.md", "line 3\n", "from two\n")
    one.publish({"ssrf.md": first}, "one")

    marked = two.publish({"ssrf.md": second}, "two").bodies["ssrf.md"]

    assert marked.conflicted
    assert "from one\n" in marked.text and "from two\n" in marked.text
    answer = Revision(CHECK.replace("line 3\n", "from one\nfrom two\n"), marked.base)
    assert isinstance(two.publish({"ssrf.md": answer}, "both"), Published)
    assert _on_growth(remote, "ssrf.md") == answer.text


def test_an_edit_the_person_made_in_main_is_kept_beside_the_growth(world):
    remote, person, instance = world
    one = instance("one")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")
    _person_edits(person, "xss.md", "line 3\n", "by hand\n")

    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 18\n", "more from one\n")}, "one again")

    assert "by hand\n" in _on_growth(remote, "xss.md")
    assert _git(remote, "merge-base", "main", GROWTH_BRANCH) == _git(remote, "rev-parse", "main")


def test_a_conflict_with_the_persons_edit_is_answered_by_the_merge(world):
    remote, person, instance = world
    one = instance("one")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")
    _person_edits(person, "ssrf.md", "line 3\n", "by hand\n")
    head = one.head()
    assert head.conflicts == {"ssrf.md"}
    marked = one.revision(head, "ssrf.md")
    assert marked.conflicted

    # Growth of another check does not wait for it.
    assert isinstance(one.publish({"xss.md": _edited(one, "xss.md", "line 5\n", "other\n")}, "other"), Published)
    answer = Revision(CHECK.replace("line 3\n", "by hand\nfrom one\n"), marked.base)
    assert isinstance(one.publish({"ssrf.md": answer}, "both"), Published)

    assert _on_growth(remote, "ssrf.md") == answer.text
    assert "other\n" in _on_growth(remote, "xss.md")
    assert not one.head().conflicts


def test_growth_the_person_squashed_into_main_is_not_offered_again(world):
    remote, person, instance = world
    one = instance("one")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")
    _git(person, "fetch", "--quiet")
    _git(person, "merge", "--quiet", "--squash", f"origin/{GROWTH_BRANCH}")
    _git(person, "commit", "--quiet", "-m", "accepted")
    _git(person, "push", "--quiet", "origin", "main")

    one.publish({"xss.md": _edited(one, "xss.md", "line 3\n", "next\n")}, "next")

    assert _git(remote, "diff", "--name-only", f"main...{GROWTH_BRANCH}").split() == ["xss.md"]


def test_an_instance_works_from_what_another_published(world):
    _remote, _person, instance = world
    one, two = instance("one"), instance("two")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")

    assert two.adopt(lambda _directory: "").changed
    assert "from one\n" in Path(two.checkout, "ssrf.md").read_text()
    assert not two.adopt(lambda _directory: "").changed


def test_an_instance_keeps_its_version_when_the_new_one_does_not_fit_its_engine(world):
    _remote, _person, instance = world
    one, two = instance("one"), instance("two")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")
    seen = []

    def refuse(directory):
        seen.append(Path(check_namespace.checks_dir(directory), "ssrf.md").read_text())
        return "an argument this engine cannot bind"

    held = two.adopt(refuse)

    assert held.held and not held.changed
    assert "from one\n" in seen[0]
    assert Path(two.checkout, "ssrf.md").read_text() == CHECK


@pytest.mark.parametrize("own_work", ["an edit", "a commit"])
def test_work_only_this_checkout_holds_is_not_discarded(world, own_work):
    _remote, _person, instance = world
    one, two = instance("one"), instance("two")
    one.publish({"ssrf.md": _edited(one, "ssrf.md", "line 3\n", "from one\n")}, "one")
    Path(two.checkout, "xss.md").write_text("mine\n")
    if own_work == "a commit":
        _git(two.checkout, "commit", "--quiet", "-am", "mine")

    assert two.adopt(lambda _directory: "").held
    assert Path(two.checkout, "xss.md").read_text() == "mine\n"
