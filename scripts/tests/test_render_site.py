"""The renderer that turns www/content.md into the landing page's prose.

The point of the split is that the copy can be edited without touching
markup, so the cases here are the ones an editor hits: a field, a list of
items, inline markdown, and — most of all — a mistake that must fail the build
rather than publish a page with a hole or a stray `{{placeholder}}` in it.
"""

import importlib.util
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "render_site", _ROOT / "scripts" / "render-site.py"
)
render_site = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(render_site)

render = render_site.render
parse = render_site.parse
RenderError = render_site.RenderError


def test_section_fields_are_substituted():
    content = "# Hero\n\ntitle: A mesh you can trust.\n"
    assert (
        render(content, "<h1>{{ hero.title }}</h1>") == "<h1>A mesh you can trust.</h1>"
    )


def test_section_names_are_slugged():
    content = "# Security note\n\ntext: hi\n"
    assert render(content, "{{security_note.text}}") == "hi"


def test_items_loop_in_order_with_title_body_and_fields():
    content = (
        "# Try\n\n"
        "## Sandbox\n\nhref: /a/\n\nKill a relay.\n\n"
        "## Lab\n\nhref: /b/\n\nRead it.\n"
    )
    template = '{{#try}}<a href="{{href}}">{{title}}</a>{{body}}{{/try}}'
    assert render(content, template) == (
        '<a href="/a/">Sandbox</a><p>Kill a relay.</p>'
        '<a href="/b/">Lab</a><p>Read it.</p>'
    )


def test_item_index_is_available_for_numbering():
    content = "# N\n\n## A\n\nx\n\n## B\n\ny\n"
    assert render(content, "{{#n}}{{index}}{{body}}{{/n}}") == "01<p>x</p>02<p>y</p>"


def test_inline_markdown():
    content = "# S\n\nt: **b** *i* `c` [l](https://x.dev)\n"
    assert render(content, "{{s.t}}") == (
        '<strong>b</strong> <em>i</em> <code>c</code> <a href="https://x.dev">l</a>'
    )


def test_html_in_prose_is_escaped_but_entities_survive():
    content = "# S\n\nt: a <b> & R&amp;D&nbsp;x\n"
    assert render(content, "{{s.t}}") == "a &lt;b&gt; &amp; R&amp;D&nbsp;x"


def test_bullets_and_paragraphs_in_a_body():
    content = "# S\n\n## I\n\nOne.\nStill one.\n\n- a\n- b\n\nTwo.\n"
    assert render(content, "{{#s}}{{body}}{{/s}}") == (
        "<p>One. Still one.</p><ul><li>a</li><li>b</li></ul><p>Two.</p>"
    )


def test_comments_never_reach_the_page():
    content = "<!-- note\nspanning lines -->\n# S\n\nt: x <!-- inline -->\n"
    assert render(content, "{{s.t}}") == "x"


def test_attr_filter_gives_plain_escaped_text_for_attributes():
    # An attribute (a meta description, an href) must get no markup, and a
    # quote in the copy must not end the attribute.
    content = '# S\n\nd: A **mesh** "you" trust\n'
    assert render(content, '<meta content="{{ s.d | attr }}">') == (
        '<meta content="A mesh &quot;you&quot; trust">'
    )


def test_missing_field_fails():
    with pytest.raises(RenderError, match="hero.title"):
        render("# Hero\n\nlede: x\n", "{{hero.title}}{{hero.lede}}")


def test_unused_field_fails_so_a_typo_is_caught():
    with pytest.raises(RenderError, match="hero.titel"):
        render("# Hero\n\ntitel: x\n", "")


def test_unused_section_fails():
    with pytest.raises(RenderError, match="extra"):
        render("# Extra\n\n## A\n\nx\n", "")


def test_unknown_loop_fails():
    with pytest.raises(RenderError, match="nope"):
        render("", "{{#nope}}{{/nope}}")


def test_item_missing_a_field_the_loop_uses_fails():
    content = "# Try\n\n## A\n\nhref: /a/\n\nx\n\n## B\n\ny\n"
    with pytest.raises(RenderError, match="B"):
        render(content, "{{#try}}{{href}}{{title}}{{body}}{{/try}}")


def test_duplicate_section_fails():
    with pytest.raises(RenderError, match="twice"):
        parse("# S\n\nt: a\n\n# S\n\nt: b\n")


def test_the_real_page_renders():
    """The shipped content and template agree — the same check the build makes."""
    out = render(
        (_ROOT / "www" / "content.md").read_text(),
        (_ROOT / "www" / "index.template.html").read_text(),
    )
    assert "{{" not in out
    assert out.startswith("<!doctype html>")


# --- optional blocks: {{?section}} ... {{/section}} --------------------------


def test_optional_block_renders_when_its_section_exists():
    content = "# Note\n\ntext: careful\n"
    assert render(content, "<a>{{?note}}<p>{{note.text}}</p>{{/note}}</a>") == (
        "<a><p>careful</p></a>"
    )


def test_optional_block_vanishes_when_its_section_is_deleted():
    # Deleting the section from content.md drops the block, and the
    # placeholders inside it are not demanded.
    assert render("", "<a>{{?note}}<p>{{note.text}}</p>{{/note}}</a>") == "<a></a>"


def test_optional_block_is_still_strict_when_present():
    # A section that is there but misspells its field is a typo, not an opt-out.
    with pytest.raises(RenderError, match="note.text"):
        render("# Note\n\ntxet: x\n", "{{?note}}{{note.text}}{{/note}}")
