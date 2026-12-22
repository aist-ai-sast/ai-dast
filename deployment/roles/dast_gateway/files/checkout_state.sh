#!/usr/bin/env bash
# What a checkout of the engine holds, read with git from its root (the current directory). One recipe, run by
# the deploy entry point on the release it ships and by the gateway role in the scan runner's checkout:
#   checkout_state.sh fingerprint  every tracked file by mode, blob and path, a link by its target, in git's byte
#                                  order; and each submodule (the check corpus) by the commit its own checkout is on
#   checkout_state.sh edits        every edit and untracked file the checkout carries beyond its commits, the
#                                  submodules' included, and a local settings file that can switch the hooks off;
#                                  nothing when it holds exactly its commits
set -euo pipefail
export LC_ALL=C

in_git() { git --no-optional-locks -c safe.directory='*' "$@"; }
submodules() { in_git ls-files --stage | awk '$1 == "160000" {print $4}'; }

case "${1:-}" in
  fingerprint)
    {
      in_git ls-files --stage
      submodules | while read -r module; do
        printf 'checkout %s %s\n' "$module" "$(in_git -C "$module" rev-parse HEAD)"
      done
    } | sha256sum | cut -d' ' -f1
    ;;
  edits)
    in_git status --porcelain --ignore-submodules=all
    submodules | while read -r module; do
      in_git -C "$module" status --porcelain | sed "s#^#$module: #"
    done
    if [ -e .claude/settings.local.json ]; then echo "?? .claude/settings.local.json"; fi
    ;;
  *)
    echo "usage: checkout_state.sh fingerprint|edits" >&2
    exit 2
    ;;
esac
