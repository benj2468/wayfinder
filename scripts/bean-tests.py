#!/usr/bin/env python3
"""Tie tests that are marked failing to the beans that track their bugs.

A test that fails because of a known bug is marked with the bug's bean:
`#[known_bug("wf-105")]` in Rust (`libs/wayfinder-known-bug`), and
`@pytest.mark.known_bug("wf-105")` in Python (the root `conftest.py`). The
marker makes the test pass only while it fails.

    bean-tests.py check   fail unless every marker names an open bean
    bean-tests.py list    print each bean that has marked tests, and the tests

`check` reads source rather than running tests, because completing a bean can
change nothing but `.beans/`, and CI builds nothing for such a change. It also
refuses Python's own expected-failure markers, which name no bean. Rust's
`#[should_panic]` stays allowed: it also tests that code panics when it should.
"""

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

OPEN = {"draft", "todo", "in-progress"}

# Where the markers are defined and tested, so named without marking anything.
NOT_SCANNED = ("conftest.py", "libs/wayfinder-known-bug/")

# Rust that can hold marker-like text without being one, then the marker.
# Block comments nest, so only their start is matched here.
RUST_TOKEN = re.compile(
    r"""
      (?P<line_comment> //[^\n]* )
    | (?P<block_comment> /\* )
    | (?P<raw_string> \b(?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes) )
    | (?P<string> "(?:\\.|[^"\\])*" )
    | (?P<char> '(?:\\[^\n]{1,10}?|[^'\\\n])' )
    | (?P<marker> \bknown_bug\s*\(\s*(?:"(?P<bean>[^"]*)")? )
    """,
    re.VERBOSE | re.DOTALL,
)
RUST_FN = re.compile(r"\bfn\s+(\w+)")


class Marker(NamedTuple):
    path: str
    line: int
    test: str
    bean: str | None  # None when the marker names no bean

    def __str__(self):
        return f"{self.path}:{self.line} {self.test}"


def block_comment_end(text, start):
    """The offset just past the (nesting) block comment that opens at `start`."""
    depth = 0
    for token in re.compile(r"/\*|\*/").finditer(text, start):
        depth += 1 if token.group() == "/*" else -1
        if depth == 0:
            return token.end()
    return len(text)


def rust_markers(path, text):
    pos = 0
    while token := RUST_TOKEN.search(text, pos):
        pos = token.end()
        if token["block_comment"]:
            pos = block_comment_end(text, token.start())
        elif token["marker"]:
            name = RUST_FN.search(text, pos)
            line = text.count("\n", 0, token.start()) + 1
            yield Marker(path, line, name[1] if name else "?", token["bean"] or None)


def python_markers(path, text):
    """Yield the file's `known_bug` markers, and `(line, name)` for each
    expected-failure marker that names no bean."""

    def visit(node, test):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            test = node.name
        bean = None
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "attr", None) == "known_bug"
        ):
            match node.args:
                case [ast.Constant(value=str(value))]:
                    bean = value or None
            yield Marker(path, node.lineno, test, bean)
            return
        name = getattr(node, "attr", None) or getattr(node, "id", None)
        if name == "known_bug":
            yield Marker(path, node.lineno, test, None)
        elif name in ("xfail", "expectedFailure"):
            yield node.lineno, name
        for child in ast.iter_child_nodes(node):
            yield from visit(child, test)

    yield from visit(ast.parse(text, path), "(module)")


def scan(root):
    """Every marker in the repository, and the problems that are not about a
    bean's status."""
    listed = subprocess.run(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "*.rs",
            "*.py",
        ],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    markers, problems = [], []
    for path in sorted(set(filter(None, listed.split("\0")))):
        file = root / path
        if path.startswith(NOT_SCANNED) or not file.is_file():
            continue
        text = file.read_text(encoding="utf-8")
        found = (
            rust_markers(path, text)
            if path.endswith(".rs")
            else python_markers(path, text)
        )
        for item in found:
            if isinstance(item, Marker):
                markers.append(item)
            else:
                line, name = item
                problems.append(
                    f"{path}:{line}: `{name}` names no bean; use "
                    '`@pytest.mark.known_bug("<bean>")` so the test is unmarked when its bug is fixed'
                )
    return markers, problems


def bean_statuses(root):
    """Each bean's status by ID, from the front matter of `.beans/**/*.md`."""
    statuses = {}
    for file in (root / ".beans").rglob("*.md"):
        front_matter = file.read_text(encoding="utf-8").split("\n---", 1)[0]
        status = re.search(r"^status:\s*(\S+)", front_matter, re.MULTILINE)
        statuses[file.name.split("--")[0]] = status[1] if status else "without a status"
    return statuses


def check(root):
    markers, problems = scan(root)
    statuses = bean_statuses(root)
    for marker in markers:
        where = f"{marker.path}:{marker.line}: `{marker.test}`"
        if marker.bean is None:
            problems.append(
                f'{where} is marked `known_bug` without a bean ID, as in "wf-105"'
            )
        elif marker.bean not in statuses:
            problems.append(
                f"{where} is marked as {marker.bean}, but there is no such bean"
            )
        elif (status := statuses[marker.bean]) not in OPEN:
            problems.append(
                f"{where} is still marked as failing for {marker.bean}, which is {status}; "
                "delete the marker if the bug is fixed, or reopen the bean"
            )
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    beans = {marker.bean for marker in markers}
    print(f"known-bug tests: {len(markers)}, open beans they name: {len(beans)}")
    return 0


def show(root):
    statuses = bean_statuses(root)
    by_bean = {}
    for marker in scan(root)[0]:
        by_bean.setdefault(marker.bean or "(no bean)", []).append(marker)
    for bean, markers in sorted(by_bean.items()):
        print(f"{bean} ({statuses.get(bean, 'no such bean')})")
        for marker in markers:
            print(f"  {marker}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["check", "list"])
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parent.parent
    )
    args = parser.parse_args()
    return check(args.root) if args.command == "check" else show(args.root)


if __name__ == "__main__":
    sys.exit(main())
