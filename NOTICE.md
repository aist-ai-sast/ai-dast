# Licensing and third-party materials

The root MIT license covers the original ai-dast engine code and documentation.
Third-party materials retain their own notices and licenses:

- Browser libraries and icons: `dast/report-templates/vendor/THIRD_PARTY_NOTICES.md`.
  Generated standalone HTML documents include their applicable license texts.
- Reviewer material: `.sdlc/reviewers/base/THIRD_PARTY_NOTICES.md` and the upstream
  license files in that directory.
- Documentation SVGs carrying Feather geometry include its MIT notice inline.

The separately distributed `pentest-skills` dependency at
`.claude/commands/checks` is outside the engine's MIT grant. Its own notices govern
its checks, supporting methodologies and dictionaries. Tools installed from
upstream repositories or package registries remain subject to their own terms.

The existing `deployment/roles/git_tools/files/v8_random_predict.py` is an
upstream-derived helper, excluded from the MIT grant. Its redistribution
permission is not established; no permission for that helper is granted by this notice.
