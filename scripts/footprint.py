#!/usr/bin/env python3
"""Measure a board image's footprint, compare two runs, and hold a budget.

This replaces the hand-kept markdown ledger that used to live in
`docs/footprint/`. A number nothing reads can drift, and that ledger was read
only by the agent that wrote it, so it had no way to catch a regression. Here
the numbers come from the linked ELF and CI checks them on every run:

- `measure` reads one board's `--release` ELF and writes its footprint as
  JSON: flash, statics, the heap array, the stack reservation, every
  allocated section, and the largest symbols.
- `report` merges a directory of those into one file. CI uploads it as the
  `footprint` artifact, so every `main` commit has a record.
- `diff` compares two reports and renders a markdown table. That is how one
  commit is compared against another. On a PR, CI writes it into the job
  summary against `main`'s run of the commit the PR was merged onto.
- `baseline` fetches that run's report from the Actions API.
- `check` fails if a board is over its budget in `footprint-budget.toml`.
  Like `stack-budget`, this is a gate on a deterministic number: on a pinned
  toolchain the same inputs link the same image, so unlike a wall-clock
  benchmark a threshold here does not flake.

**Compare CI's numbers with CI's.** Log callsites and panic locations embed
source paths. The checkout's own is stripped at build time, and `measure`
refuses an image that still names it (`count_paths`), but a dependency's path
includes `$CARGO_HOME`, and a nightly compiler differs again.
`just footprint` is for finding out where bytes went locally, not for
producing numbers to compare with CI's.

The ELF is parsed here directly rather than through `readelf`/`llvm-nm`, so
that the same code reads an Arm, RISC-V or Xtensa image with no toolchain on
`PATH`.
"""

import argparse
import json
import os
import re
import struct
import sys
import urllib.request
import zipfile
from io import BytesIO
from pathlib import Path

import tomllib

# The checkout this script is part of, whose path no image may contain.
REPO_ROOT = Path(__file__).resolve().parent.parent

SCHEMA = 1
TOP_SYMBOLS = 25

SHT_NOBITS = 8
SHT_SYMTAB = 2
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
STT_OBJECT = 1
STT_FUNC = 2

# Sections that are not anything a static owns. `.stack` is the RAM the
# linker left over once statics were placed (esp-hal, and cortex-m-rt when it
# emits one): it grows when statics shrink, so counting it would cancel every
# saving out.
STACK_SECTIONS = {".stack"}

# The allocator's backing array: `HEAP_MEM` on the nRF boards (where `HEAP` is
# the small allocator struct beside it), `HEAP` on the ESP boards, where
# `esp_alloc::heap_allocator!` makes the array itself a static named `HEAP`.
HEAP_NAMES = {"HEAP_MEM", "HEAP"}

DIMENSIONS = ("flash", "statics", "heap")


# --- reading an ELF ----------------------------------------------------------


def _sections(elf):
    if elf[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if elf[4] != 1 or elf[5] != 1:
        raise ValueError("only 32-bit little-endian ELF images are supported")
    (shoff,) = struct.unpack_from("<I", elf, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x2E)
    raw = [
        struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shentsize)
        for i in range(shnum)
    ]
    names_off = raw[shstrndx][4]
    out = []
    for name, sh_type, flags, _addr, off, size, link, _info, _align, entsize in raw:
        end = elf.index(b"\0", names_off + name)
        out.append(
            {
                "name": elf[names_off + name : end].decode(),
                "type": sh_type,
                "flags": flags,
                "offset": off,
                "size": size,
                "link": link,
                "entsize": entsize,
            }
        )
    return out


def _symbols(elf, sections):
    for sec in sections:
        if sec["type"] != SHT_SYMTAB:
            continue
        strtab = sections[sec["link"]]["offset"]
        for i in range(sec["size"] // 16):
            name, _value, size, info, _other, _shndx = struct.unpack_from(
                "<IIIBBH", elf, sec["offset"] + i * 16
            )
            kind = info & 0xF
            if size == 0 or kind not in (STT_OBJECT, STT_FUNC):
                continue
            end = elf.index(b"\0", strtab + name)
            yield (
                elf[strtab + name : end].decode(errors="replace"),
                size,
                "object" if kind == STT_OBJECT else "func",
            )


_ESCAPES = {
    "SP": "@",
    "BP": "*",
    "RF": "&",
    "LT": "<",
    "GT": ">",
    "LP": "(",
    "RP": ")",
    "C": ",",
}
_HASH = re.compile(r"h[0-9a-f]{16}")


def _unescape(segment):
    if segment.startswith("_$"):
        segment = segment[1:]

    def one(m):
        code = m.group(1)
        if code in _ESCAPES:
            return _ESCAPES[code]
        if code.startswith("u"):
            return chr(int(code[1:], 16))
        return m.group(0)

    return re.sub(r"\$([A-Za-z0-9]+)\$", one, segment).replace("..", "::")


class _NotV0(Exception):
    """Not a v0 name, or one with a part `_V0` does not read."""


_V0_BASIC = {
    "a": "i8",
    "b": "bool",
    "c": "char",
    "d": "f64",
    "e": "str",
    "f": "f32",
    "h": "u8",
    "i": "isize",
    "j": "usize",
    "l": "i32",
    "m": "u32",
    "n": "i128",
    "o": "u128",
    "p": "_",
    "s": "i16",
    "t": "u16",
    "u": "()",
    "v": "...",
    "x": "i64",
    "y": "u64",
    "z": "!",
}


class _V0:
    """Reads one v0 name (rustc book, "v0 Symbol Format"), left to right.

    Leaves out what changes without the function changing: every
    disambiguator, which for a crate is a hash of its version and compiler.
    Leaves out lifetimes too, except as a generic argument. Punycode names and
    constants of a structural type raise `_NotV0`: no image has one."""

    def __init__(self, s):
        self.s = s
        self.i = 0

    def peek(self):
        return self.s[self.i : self.i + 1]

    def eat(self, c):
        if self.peek() != c:
            return False
        self.i += 1
        return True

    def match(self, pattern):
        m = re.compile(pattern).match(self.s, self.i)
        if not m:
            raise _NotV0
        self.i = m.end()
        return m

    def many(self, one):
        """`one` repeated up to the closing `E`."""
        out = []
        while not self.eat("E"):
            out.append(one())
        return out

    def base62(self):
        digits = self.match(r"([0-9a-zA-Z]*)_").group(1)
        n = 0
        for c in digits:
            n = n * 62 + int(c, 36) + (26 if c.isupper() else 0)
        return n + 1 if digits else 0

    def skip(self, tag):
        """An optional disambiguator (`s`), binder (`G`) or lifetime (`L`)."""
        if self.eat(tag):
            self.base62()

    def ident(self):
        # No leading zeros: a closure's empty name is a bare `0`, directly
        # followed by the next identifier's length (`04HEAP`).
        n = int(self.match(r"(0|[1-9]\d*)_?").group(1))
        name = self.s[self.i : self.i + n]
        if len(name) < n:
            raise _NotV0
        self.i += n
        return name

    def backref(self, read):
        """`read` at an earlier position, then carry on from here."""
        start = self.i - 1
        target = self.base62()
        if target >= start:
            raise _NotV0
        resume, self.i = self.i, target
        out = read()
        self.i = resume
        return out

    def path(self, value=False):
        """`value` is whether the path names a function or static rather than a
        type: generic arguments then follow a `::`."""
        tag = self.match("[CMXYNIB]").group()
        if tag == "B":
            return self.backref(lambda: self.path(value))
        if tag == "C":
            self.skip("s")
            return self.ident()
        if tag == "N":
            space = self.match("[a-zA-Z]").group()
            parent = self.path(value)
            self.skip("s")
            name = self.ident()
            if space.isupper():
                kind = {"C": "closure", "S": "shim"}.get(space, space)
                name = f"{{{kind}:{name}}}" if name else f"{{{kind}}}"
            elif not name:
                # A tuple struct's constructor (`Nc…0`) is named by its type.
                return parent
            return f"{parent}::{name}"
        if tag == "I":
            head = self.path(value)
            args = ", ".join(self.many(self.generic_arg))
            return f"{head}::<{args}>" if value else f"{head}<{args}>"
        if tag in "MX":
            # Where the impl block is, which its type and trait already say.
            self.skip("s")
            self.path()
        of = self.type()
        return f"<{of}>" if tag == "M" else f"<{of} as {self.path()}>"

    def generic_arg(self):
        if self.peek() == "L":
            self.skip("L")
            return "'_"
        if self.eat("K"):
            return self.const()
        return self.type()

    def type(self):
        tag = self.peek()
        if tag in _V0_BASIC:
            self.i += 1
            return _V0_BASIC[tag]
        if tag in "CMXYNI":
            return self.path()
        self.i += 1
        if tag == "B":
            return self.backref(self.type)
        if tag == "A":
            return f"[{self.type()}; {self.const()}]"
        if tag == "S":
            return f"[{self.type()}]"
        if tag == "T":
            items = self.many(self.type)
            return f"({items[0]},)" if len(items) == 1 else f"({', '.join(items)})"
        if tag in "RQ":
            self.skip("L")
            return ("&" if tag == "R" else "&mut ") + self.type()
        if tag in "PO":
            return ("*const " if tag == "P" else "*mut ") + self.type()
        if tag == "F":
            return self.fn_sig()
        if tag == "D":
            self.skip("G")
            bounds = " + ".join(self.many(self.dyn_trait))
            self.skip("L")
            return f"dyn {bounds}"
        raise _NotV0

    def fn_sig(self):
        self.skip("G")
        out = "unsafe " if self.eat("U") else ""
        if self.eat("K"):
            abi = "C" if self.eat("C") else self.ident().replace("_", "-")
            out += f'extern "{abi}" '
        out += f"fn({', '.join(self.many(self.type))})"
        result = self.type()
        return out if result == "()" else f"{out} -> {result}"

    def dyn_trait(self):
        trait = self.path()
        items = []
        while self.eat("p"):
            name = self.ident()
            items.append(f"{name} = {self.type()}")
        if not items:
            return trait
        if trait.endswith(">"):
            return f"{trait[:-1]}, {', '.join(items)}>"
        return f"{trait}<{', '.join(items)}>"

    def const(self):
        if self.eat("B"):
            return self.backref(self.const)
        if self.eat("p"):
            return "_"
        kind = self.match("[abchijlmnostxy]").group()
        sign, digits = self.match("(n?)([0-9a-f]*)_").groups()
        n = int(digits or "0", 16)
        if kind == "b":
            return "true" if n else "false"
        if kind == "c":
            return repr(chr(n))
        return f"{'-' if sign else ''}{n}"

    def symbol(self):
        name = self.path(value=True)
        # The crate that instantiated a generic, which a reader of a size list
        # does not need, then whatever LLVM appended to a clone.
        if self.peek() not in ("", "."):
            self.path()
        if self.peek() not in ("", "."):
            raise _NotV0
        return name


def demangle(name):
    """Rust's legacy (`_ZN…E`) mangling, without the hash, and v0 (`_R…`),
    which the rustc we pin emits, without the crates' hashes. Anything
    else is returned unchanged rather than half-decoded: C symbols, and the
    few v0 names `_V0` does not read."""
    if name.startswith("_R"):
        try:
            return _V0(name[2:]).symbol()
        except (_NotV0, ValueError, OverflowError, RecursionError):
            return name
    if not (name.startswith("_ZN") and name.endswith("E")):
        return name
    body, parts, i = name[3:-1], [], 0
    while i < len(body):
        m = re.match(r"\d+", body[i:])
        if not m:
            return name
        n = int(m.group(0))
        i += len(m.group(0))
        parts.append(body[i : i + n])
        i += n
    if parts and _HASH.fullmatch(parts[-1]):
        parts.pop()
    return "::".join(_unescape(p) for p in parts)


def measure(elf):
    """The footprint of one linked image, from its bytes.

    - `flash`: every allocated section that has bytes in the file. That
      includes `.data` and code copied into RAM at boot (the ESP32-C6's
      `.rwtext`): their contents are stored in flash.
    - `statics`: every allocated, writable section (`.data`, `.bss`,
      `.uninit`) except the stack reservation.
    - `heap`: the allocator's backing array, already inside `statics`.
    - `stack_reserved`: a `.stack` section, if the linker emits one.
    """
    sections = _sections(elf)
    flash = statics = stack = 0
    sizes = {}
    for s in sections:
        if not s["flags"] & SHF_ALLOC or s["size"] == 0:
            continue
        sizes[s["name"]] = s["size"]
        if s["name"] in STACK_SECTIONS:
            stack += s["size"]
            continue
        if s["type"] != SHT_NOBITS:
            flash += s["size"]
        if s["flags"] & SHF_WRITE:
            statics += s["size"]

    symbols = [
        {"name": demangle(n), "size": size, "kind": kind}
        for n, size, kind in _symbols(elf, sections)
    ]
    heap = max(
        (
            s["size"]
            for s in symbols
            if s["kind"] == "object" and s["name"].rsplit("::", 1)[-1] in HEAP_NAMES
        ),
        default=0,
    )
    symbols.sort(key=lambda s: (-s["size"], s["name"]))
    return {
        "flash": flash,
        "statics": statics,
        "heap": heap,
        "stack_reserved": stack,
        "sections": sizes,
        "symbols": symbols[:TOP_SYMBOLS],
    }


def count_paths(elf, root):
    """How many times the image's flash names a file under directory `root`.

    `tracing` names every callsite after its source file, so a build that
    does not remap the checkout's path stores it in flash a couple of hundred
    times, and the image's size then depends on where the tree was cloned."""
    needle = str(root).encode() + b"/"
    return sum(
        elf.count(needle, s["offset"], s["offset"] + s["size"])
        for s in _sections(elf)
        if s["flags"] & SHF_ALLOC and s["type"] != SHT_NOBITS
    )


# --- comparing two reports ---------------------------------------------------


def _symbol_sizes(board):
    sizes = {}
    for s in board.get("symbols", ()):
        sizes[s["name"]] = sizes.get(s["name"], 0) + s["size"]
    return sizes


def diff(base, head):
    """Per board, `(before, after)` for each dimension, `None` for a side the
    board is missing from, plus the top symbols whose size moved as
    `(name, before, after)`, biggest move first."""
    rows = {}
    for name in sorted(set(base["boards"]) | set(head["boards"])):
        b, h = base["boards"].get(name), head["boards"].get(name)
        row = {d: (b and b[d], h and h[d]) for d in DIMENSIONS}
        bs, hs = _symbol_sizes(b or {}), _symbol_sizes(h or {})
        moved = [
            (s, bs.get(s), hs.get(s))
            for s in set(bs) | set(hs)
            if bs.get(s) != hs.get(s)
        ]
        moved.sort(key=lambda m: (-abs((m[2] or 0) - (m[1] or 0)), m[0]))
        row["symbols"] = moved
        rows[name] = row
    return rows


def _n(v):
    return "—" if v is None else f"{v:,}"


def _delta(before, after):
    if before is None or after is None:
        return "new" if before is None else "gone"
    d = after - before
    return f"{d:+,}" if d else "0"


def render_diff(rows, base_label="base", head_label="head"):
    """A markdown table of `diff`'s rows, for a job summary or a terminal."""
    changed = any(
        row[d][0] != row[d][1] for row in rows.values() for d in DIMENSIONS
    ) or any(row["symbols"] for row in rows.values())
    if not changed:
        return "No change in any board's footprint.\n"
    out = [
        f"| Board | | {base_label} (B) | {head_label} (B) | Change |",
        "|---|---|--:|--:|--:|",
    ]
    for name, row in rows.items():
        for d in DIMENSIONS:
            b, h = row[d]
            out.append(f"| {name} | {d} | {_n(b)} | {_n(h)} | {_delta(b, h)} |")
    for name, row in rows.items():
        if not row["symbols"]:
            continue
        out += [
            "",
            f"<details><summary>{name}: symbols that moved</summary>",
            "",
            "| Symbol | Before | After | Change |",
            "|---|--:|--:|--:|",
        ]
        for sym, b, h in row["symbols"][:15]:
            out.append(f"| `{sym}` | {_n(b)} | {_n(h)} | {_delta(b, h)} |")
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


# --- budgets -----------------------------------------------------------------


def check(report, budgets):
    """Every way the report breaks `budgets`, as one line each: a board over
    a budget, a measured board with no budget, or a budget for a board that
    was not measured. The last two matter as much as the first: either one
    is a board that is no longer gated, and nothing would say so."""
    problems = []
    boards = report["boards"]
    for name in sorted(set(boards) | set(budgets)):
        if name not in budgets:
            problems.append(
                f"{name}: measured but has no budget in footprint-budget.toml"
            )
            continue
        if name not in boards:
            problems.append(f"{name}: has a budget but was not measured")
            continue
        for d, limit in budgets[name].items():
            if d not in DIMENSIONS:
                problems.append(f"{name}: unknown budget key {d!r}")
            elif boards[name][d] > limit:
                v = boards[name][d]
                problems.append(
                    f"{name}: {d} {v} B is {v - limit} B over its {limit} B budget"
                )
    return problems


# --- the baseline a PR is compared against -----------------------------------


def pick_baseline(artifacts, parent_sha, branch="main", exclude_run=None):
    """From the Actions API's artifact list (newest first), `branch`'s
    artifact for `parent_sha` if there is one, else `branch`'s newest.

    A PR's run builds `refs/pull/N/merge`, the PR merged onto `branch`'s tip,
    and that merge's first parent is the tip. `branch`'s run of that commit is
    therefore exactly the image before the PR. The newest one is the fallback
    for when that run never finished or uploaded nothing.

    `exclude_run` is the calling run's id: the `footprint` job runs after its
    own run uploaded, so on `branch` the newest artifact is its own."""

    def ours(run):
        # A fork's PR from its own `main` also reports `head_branch: main`.
        return (
            run.get("head_branch") == branch
            and run.get("head_repository_id") == run.get("repository_id")
            and (exclude_run is None or run.get("id") != exclude_run)
        )

    live = [
        a for a in artifacts if not a.get("expired") and ours(a.get("workflow_run", {}))
    ]
    for a in live:
        if a["workflow_run"]["head_sha"] == parent_sha:
            return a
    return live[0] if live else None


def _api(url, token):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    # Unredirected: the download redirects to blob storage, which rejects a
    # request that carries GitHub's token.
    req.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def fetch_baseline(repo, parent_sha, out, token, exclude_run=None, name="footprint"):
    listing = json.loads(
        _api(
            f"https://api.github.com/repos/{repo}/actions/artifacts?name={name}&per_page=100",
            token,
        )
    )
    chosen = pick_baseline(
        listing.get("artifacts", []), parent_sha, exclude_run=exclude_run
    )
    if chosen is None:
        return None
    archive = zipfile.ZipFile(BytesIO(_api(chosen["archive_download_url"], token)))
    Path(out).write_bytes(archive.read("footprint.json"))
    return chosen["workflow_run"]["head_sha"]


# --- command line ------------------------------------------------------------


def _load(path):
    data = json.loads(Path(path).read_text())
    if data.get("schema") != SCHEMA:
        sys.exit(f"{path}: schema {data.get('schema')}, this script reads {SCHEMA}")
    return data


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("measure", help="measure one board's ELF")
    p.add_argument("elf")
    p.add_argument("--board", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("report", help="merge a directory of measurements")
    p.add_argument("dir")
    p.add_argument("--out", required=True)
    p.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))

    p = sub.add_parser("check", help="hold a report to footprint-budget.toml")
    p.add_argument("report")
    p.add_argument(
        "--budget",
        default=str(Path(__file__).resolve().parent / "footprint-budget.toml"),
    )

    p = sub.add_parser("diff", help="compare two reports as markdown")
    p.add_argument("base")
    p.add_argument("head")

    p = sub.add_parser("baseline", help="fetch main's report from GitHub Actions")
    p.add_argument("--repo", required=True)
    p.add_argument("--parent", required=True, help="the sha to prefer")
    p.add_argument(
        "--exclude-run",
        type=int,
        default=int(os.environ["GITHUB_RUN_ID"])
        if os.environ.get("GITHUB_RUN_ID")
        else None,
        help="a workflow run whose artifact is never the baseline (default: this run)",
    )
    p.add_argument("--out", required=True)

    args = ap.parse_args(argv)

    if args.cmd == "measure":
        elf = Path(args.elf).read_bytes()
        if paths := count_paths(elf, REPO_ROOT):
            print(
                f"FAIL {args.board}: the image names {REPO_ROOT} {paths} times, so "
                "its size depends on this directory. Build it through `just`, or "
                f"with --remap-path-prefix={REPO_ROOT}=. in "
                "CARGO_TARGET_<TRIPLE>_RUSTFLAGS."
            )
            return 1
        m = {"board": args.board, **measure(elf)}
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(m, indent=1) + "\n")
        print(
            f"{args.board}: flash {m['flash']:,} B, statics {m['statics']:,} B, "
            f"heap {m['heap']:,} B"
        )
    elif args.cmd == "report":
        boards = {}
        for f in sorted(Path(args.dir).glob("*.json")):
            m = json.loads(f.read_text())
            boards[m.pop("board")] = m
        out = {"schema": SCHEMA, "commit": args.commit, "boards": boards}
        Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    elif args.cmd == "check":
        budgets = tomllib.loads(Path(args.budget).read_text()).get("boards", {})
        problems = check(_load(args.report), budgets)
        for line in problems:
            print(f"FAIL {line}")
        if problems:
            return 1
        print(f"every board within budget ({args.budget})")
    elif args.cmd == "diff":
        base, head = _load(args.base), _load(args.head)
        print(
            render_diff(
                diff(base, head),
                base["commit"][:10] or "base",
                head["commit"][:10] or "head",
            ),
            end="",
        )
    elif args.cmd == "baseline":
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            sys.exit("baseline: GITHUB_TOKEN is not set")
        sha = fetch_baseline(args.repo, args.parent, args.out, token, args.exclude_run)
        if sha is None:
            print("no footprint artifact from main to compare against")
        else:
            print(f"baseline: main at {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
