#!/usr/bin/env python3
"""Render the landing page's prose from www/content.md into its template.

The page's words live in `www/content.md` so they can be edited without
touching markup; `www/index.template.html` holds the markup and names each
piece of copy with a placeholder. This script joins the two. Standard library
only, because the site deliberately has no toolchain (www/README.md).

Content format (the header comment in content.md is the editor's copy of this):

    # Section            -> section key "section" (lowercased, spaces -> _)
    key: value           -> a field of the section, or of the current item
    ## Item title        -> one item in the section's list
    other lines          -> the section's or item's `body`

Template syntax:

    {{ section.key }}            a section field, inline markdown rendered
    {{ section.key | attr }}     the same as plain escaped text, for attributes
    {{?section}} ... {{/section}}  only if content.md has that section, so
                                 deleting the section removes the block
    {{#section}} ... {{/section}}  once per item; inside, {{title}}, {{body}},
                                 {{index}} (01, 02, ...) and the item's fields

Every mismatch is an error, in both directions: a placeholder with no copy
behind it, and copy no placeholder shows. A typo in content.md therefore
fails the build instead of vanishing from the page.

Usage: render-site.py <content.md> <template.html> <out.html>
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path


class RenderError(Exception):
    """The content and the template disagree; the message says where."""


_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_FIELD = re.compile(r"^([a-z][a-z0-9_]*):\s*(.*)$")
_ENTITY = re.compile(r"&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);")
_OPTIONAL = re.compile(r"\{\{\?\s*([a-z0-9_]+)\s*\}\}(.*?)\{\{/\s*\1\s*\}\}", re.DOTALL)
_LOOP = re.compile(r"\{\{#\s*([a-z0-9_]+)\s*\}\}(.*?)\{\{/\s*\1\s*\}\}", re.DOTALL)
_VAR = re.compile(r"\{\{\s*([a-z0-9_.]+)\s*(\|\s*attr\s*)?\}\}")


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def _escape(text: str) -> str:
    """Escape HTML, leaving an entity the editor typed (`&nbsp;`) alone."""
    out, last = [], 0
    for m in _ENTITY.finditer(text):
        out.append(html.escape(text[last : m.start()], quote=False))
        out.append(m.group(0))
        last = m.end()
    out.append(html.escape(text[last:], quote=False))
    return "".join(out)


def inline(text: str) -> str:
    """Inline markdown: **bold**, *italic*, `code`, [text](url)."""
    text = _escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\*(.+?)\*", r"<em>\1</em>", text)
    text = re.sub(
        r"\[([^\]]+)\]\(([^)\s]+)\)",
        lambda m: f'<a href="{m.group(2).replace(chr(34), "&quot;")}">{m.group(1)}</a>',
        text,
    )
    return text


def plain(text: str) -> str:
    """The text with markdown markers stripped, escaped for an attribute."""
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*`]", "", text)
    return _escape(text).replace('"', "&quot;")


def block(lines: list[str]) -> str:
    """Paragraphs and `- ` bullet lists from a body's lines."""
    out, para, items = [], [], []

    def flush():
        if para:
            out.append(f"<p>{inline(' '.join(para))}</p>")
            para.clear()
        if items:
            out.append(
                "<ul>" + "".join(f"<li>{inline(i)}</li>" for i in items) + "</ul>"
            )
            items.clear()

    for line in lines:
        line = line.strip()
        if not line:
            flush()
        elif line.startswith("- "):
            if para:
                flush()
            items.append(line[2:])
        else:
            if items:
                flush()
            para.append(line)
    flush()
    return "".join(out)


class _Node:
    """A section or an item: named fields plus body lines."""

    def __init__(self, name: str):
        self.name = name
        self.fields: dict[str, str] = {}
        self.body: list[str] = []

    def set(self, key: str, value: str):
        if key in self.fields:
            raise RenderError(f"{self.name}: field {key!r} is given twice")
        self.fields[key] = value


class Section(_Node):
    """One `# Section`: its own fields, body and `## Item`s."""

    def __init__(self, name: str):
        super().__init__(name)
        self.items: list[_Node] = []


def parse(content: str) -> dict[str, Section]:
    """Parse content.md into sections keyed by their slug."""
    content = _COMMENT.sub("", content)
    sections: dict[str, Section] = {}
    section: Section | None = None
    node: _Node | None = None
    for raw in content.splitlines():
        line = raw.rstrip()
        if line.startswith("# "):
            key = _slug(line[2:])
            if key in sections:
                raise RenderError(f"section {line[2:].strip()!r} appears twice")
            section = node = sections[key] = Section(key)
            continue
        if line.startswith("## "):
            if section is None:
                raise RenderError(f"item {line[3:]!r} comes before any section")
            node = _Node(line[3:].strip())
            section.items.append(node)
            continue
        if node is None:
            if line.strip():
                raise RenderError(f"text before the first section: {line!r}")
            continue
        m = _FIELD.match(line)
        if m:
            node.set(m.group(1), m.group(2).strip())
        else:
            node.body.append(line)
    return sections


def render(content: str, template: str) -> str:
    """Fill `template` from `content`, failing on any mismatch between them."""
    sections = parse(content)
    used: set[tuple[str, str]] = set()
    looped: set[str] = set()

    def value(node: _Node, key: str, where: str, attr: bool) -> str:
        if key == "title" and node.name and not isinstance(node, Section):
            text = node.name
        elif key == "body":
            used.add((where, key))
            if not any(line.strip() for line in node.body):
                raise RenderError(f"{where}: no body text")
            return block(node.body)
        elif key in node.fields:
            text = node.fields[key]
            used.add((where, key))
        else:
            raise RenderError(
                f"{where}.{key}: the template uses it but content.md has no such field"
            )
        return plain(text) if attr else inline(text)

    def loop(m: re.Match) -> str:
        name, inner = m.group(1), m.group(2)
        section = sections.get(name)
        if section is None or not section.items:
            raise RenderError(
                f"{name}: the template loops over it but content.md has no such section with items"
            )
        looped.add(name)
        parts = []
        for i, item in enumerate(section.items, 1):

            def var(v: re.Match, item=item, i=i) -> str:
                key = v.group(1)
                if key == "index":
                    return f"{i:02d}"
                if "." in key:
                    return top(v)
                return value(item, key, f"{name} / {item.name}", bool(v.group(2)))

            parts.append(_VAR.sub(var, inner))
        for item in section.items:
            for key in item.fields:
                if (f"{name} / {item.name}", key) not in used:
                    raise RenderError(
                        f"{name} / {item.name}: field {key!r} is never shown on the page"
                    )
            if (
                any(line.strip() for line in item.body)
                and (f"{name} / {item.name}", "body") not in used
            ):
                raise RenderError(
                    f"{name} / {item.name}: body text is never shown on the page"
                )
        return "".join(parts)

    def top(v: re.Match) -> str:
        path = v.group(1)
        if "." not in path:
            raise RenderError(
                f"{{{{{path}}}}} is outside any loop; write section.field"
            )
        name, key = path.split(".", 1)
        section = sections.get(name)
        if section is None:
            raise RenderError(f"{path}: content.md has no section {name!r}")
        return value(section, key, name, bool(v.group(2)))

    # An optional block exists only while its section does: delete the section
    # from content.md and the block goes with it, placeholders and all.
    out = _OPTIONAL.sub(
        lambda m: m.group(2) if m.group(1) in sections else "", template
    )
    out = _LOOP.sub(loop, out)
    out = _VAR.sub(top, out)
    if "{{" in out:
        stray = out[out.index("{{") :][:40]
        raise RenderError(f"unrendered placeholder: {stray!r}")

    for name, section in sections.items():
        for key in section.fields:
            if (name, key) not in used:
                raise RenderError(
                    f"{name}.{key}: in content.md but never shown on the page"
                )
        if any(line.strip() for line in section.body) and (name, "body") not in used:
            raise RenderError(f"{name}: body text is never shown on the page")
        if section.items and name not in looped:
            raise RenderError(f"{name}: its items are never shown on the page")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    content, template, out = argv[1:]
    try:
        page = render(Path(content).read_text(), Path(template).read_text())
    except RenderError as err:
        print(f"render-site: {err}", file=sys.stderr)
        return 1
    Path(out).write_text(page)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
