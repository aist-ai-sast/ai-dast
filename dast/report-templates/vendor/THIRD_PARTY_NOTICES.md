# Report runtime libraries and icons

The report bundles these unmodified upstream browser distributions:

| Files | Upstream package | License |
|---|---|---|
| `react.js`, `react-dom.js` | [React and React DOM 18.3.1](https://www.npmjs.com/package/react-dom/v/18.3.1) | [MIT](react-LICENSE) |
| `htm.js` | [htm 3.1.1](https://www.npmjs.com/package/htm/v/3.1.1) | [Apache-2.0](htm-LICENSE) |

The upstream copyright notices remain in the distributions and license files.

The inline icon geometry in the report, archive and login templates comes from
[Lucide](https://lucide.dev). [lucide-LICENSE](lucide-LICENSE) contains Lucide's ISC notice and
the MIT notice for icons derived from Feather. The existing Jinja loader includes these notices
through `icon-notice.html.j2` into the standalone output pages. `browser-notices.html.j2` adds the
React and htm licenses to pages that inline their distributions. Reports retain the notices when
copied or included in an offline archive; no external license download is required.

License source: https://raw.githubusercontent.com/lucide-icons/lucide/main/LICENSE
(retrieved 2026-11-29; SHA-256 `b495047bd93a9b06913511076f504daba17d5bbeb3e0650f3bb53a4220329c57`).
