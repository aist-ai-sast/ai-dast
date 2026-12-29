#!/usr/bin/env bash
# What a checkout of the engine holds, read with git from its root (the current directory). One recipe, run by
# the deploy entry point on the release it ships and by the gateway role in the scan runner's checkout:
#   checkout_state.sh fingerprint  every tracked file by mode, blob and path, a link by its target, in git's byte
#                                  order, and each submodule (the check corpus) by the commit the release pins
#   checkout_state.sh moved        each submodule whose own checkout is on another commit than the pinned one
#   checkout_state.sh edits        every edit and untracked file the checkout carries beyond its commits, the
#                                  submodules' included, and a local settings file that can switch the hooks off;
#                                  nothing when it holds exactly its commits
set -euo pipefail
export LC_ALL=C

in_git() { git --no-optional-locks -c safe.directory='*' "$@"; }
submodules() { in_git ls-files --stage | awk '$1 == "160000" {print $4}'; }

case "${1:-}" in
  fingerprint)
    in_git ls-files --stage | sha256sum | cut -d' ' -f1
    ;;
  moved)
    in_git ls-files --stage | awk '$1 == "160000" {print $2, $4}' | while read -r pinned module; do
      actual="$(in_git -C "$module" rev-parse HEAD)"
      [ "$actual" = "$pinned" ] || printf '%s is on %s, the release pins %s\n' "$module" "$actual" "$pinned"
    done
    ;;
  edits)
    in_git status --porcelain --ignore-submodules=all
    submodules | while read -r module; do
      in_git -C "$module" status --porcelain | sed "s#^#$module: #"
    done
    if [ -e .claude/settings.local.json ]; then echo "?? .claude/settings.local.json"; fi
    ;;
  *)
    echo "usage: checkout_state.sh fingerprint|moved|edits" >&2
    exit 2
    ;;
esac
