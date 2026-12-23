"""Escaped Jinja environments for report and archive rendering."""

from __future__ import annotations

import functools
import html
import os
import re

import jinja2
from markdown_it import MarkdownIt
from markupsafe import Markup
from pygments import highlight as _pygments_highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

from dastlib import kernel as kernel_mod

# classprefix is required: finding.css already defines bare .c/.k (see "code,.c,.k,.inl" in it, which
# styles inline code) and that collides with Pygments' default short
# class names — without a prefix every keyword/comment token would inherit that inline-code pill style.
_PYGMENTS_FORMATTER = HtmlFormatter(nowrap=True, style="native", nobackground=True, classprefix="pyg-")

#: Renders a finding's authored Markdown fields. Raw HTML and images are off, so captured markup shows as text and
#: a page loads nothing it quotes; a single newline is a line break, as on the importing platform.
_MARKDOWN = MarkdownIt("commonmark", {"html": False, "breaks": True}).disable("image")

_EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF☀-➿️‍]"
)


def escape(value):
    """HTML-escape text (incl. quotes) so captured content is safe in both text and attribute
    contexts — uses stdlib html.escape rather than a partial hand-rolled replace chain."""
    return html.escape(str(value) if value is not None else "", quote=True)


def _finalize(value):
    """Escape every rendered value, and leave one that already declares itself HTML alone."""
    return value if hasattr(value, "__html__") else Markup(escape(value))


def markdown(text):
    """A finding's Markdown field as block HTML."""
    return Markup(_MARKDOWN.render(text or ""))


def markdown_inline(text):
    """One line of a finding's Markdown, with no paragraph around it."""
    return Markup(_MARKDOWN.renderInline(text or ""))


def highlight(code, language=""):
    """Render a source-code snippet to syntax-highlighted static HTML via Pygments (real lexers,
    not a hand-rolled tokenizer). Runs once at report-generation time; the output is plain HTML —
    no JS or Python runtime needed to view the resulting report."""
    try:
        lexer = get_lexer_by_name(language or "python")
    except ClassNotFound:
        lexer = get_lexer_by_name("text")
    return Markup(_pygments_highlight(code, lexer, _PYGMENTS_FORMATTER))


#: What a removed emoji leaves behind. Guillemets, like `secret_scrub`'s own markers, so a reader sees that
#: the page was edited rather than reading two opposite tool lines as the same text.
_EMOJI_MARKER = kernel_mod.engine_note("emoji")


def marked_emoji(text):
    """Text with every emoji replaced by a visible marker: a report is a client deliverable, and an
    emoji in one is chat.

    Replaced rather than deleted: `\u2713` and `\u2717` are both emoji here, so deleting them renders a
    tool's pass line and its fail line identically, and the character is sometimes the finding itself. Marked
    rather than refused: a report is lost over one character its author may not even have written.
    """
    return _EMOJI_RE.sub(_EMOJI_MARKER, text or "")


@functools.lru_cache(maxsize=8)
def environment(templates_dir):
    """The template environment rooted at `templates_dir`, compiled once per directory.

    `trim_blocks` and `lstrip_blocks` are on so a `{% %}` tag sitting on its own line contributes
    nothing to the page: without them every conditional section in a finding report would emit the
    whitespace around its own tags, and the reports these templates replace had none.
    """
    jinja_environment = jinja2.Environment(
        loader=jinja2.FileSystemLoader(templates_dir),
        autoescape=True,
        finalize=_finalize,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    jinja_environment.filters["markdown"] = markdown
    jinja_environment.filters["markdown_inline"] = markdown_inline
    jinja_environment.filters["highlight"] = highlight
    return jinja_environment


def asset(templates_dir, name):
    """A stylesheet or vendored script from the template root, inlined into a page verbatim."""
    return Markup(kernel_mod.read_text(os.path.join(templates_dir, name)))


def render(templates_dir, name, **values):
    """Render one template from the root at `templates_dir`, with every emoji in it marked.

    Marked here, where the page is assembled, rather than per field: a per-field filter leaves whichever
    field nobody thought of, and that field reaches the report unmarked.
    """
    return marked_emoji(environment(templates_dir).get_template(name).render(**values))
