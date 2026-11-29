"""What the engine accepts as a git ref it will hand to git.

Here rather than beside either reader because both the wire contract (an integrator's trigger) and
the target-spec vocabulary (a declared branch) hold a ref to this rule; holding it in either one
makes the foundation depend on the layer above it.
"""

from __future__ import annotations


def valid_git_ref(value: object) -> bool:
    """Whether `value` is a branch or tag name a run may hand to git.

    The one rule for every ref the engine takes off the wire or out of a spec, so a ref refused in
    one place is refused in both. Enforces the parts of `git check-ref-format` that keep a ref safe
    in argument position — a safe subset of git's own rejections, not an equivalence — plus two of
    its own: a leading `-`, which git would read as an option, and a length cap.
    """
    if not isinstance(value, str) or not value or len(value) > 255:
        return False
    if value.startswith(("-", ".", "/")) or value.endswith((".", "/", ".lock")):
        return False
    if ".." in value or "@{" in value or "//" in value:
        return False
    return not any(character.isspace() or ord(character) < 32 or character in "~^:?*[\\" for character in value)
