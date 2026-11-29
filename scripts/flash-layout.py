#!/usr/bin/env python3
"""Flash-layout gate for the Cortex-M boards.

Answers, from the source tree alone: *can a board's image and its durable
store ever occupy the same flash?*

Each board states its layout twice, in two languages that never see each
other. `memory.x` gives the linker the image region, and a
`DURABLE_STORE_BASE` constant in the board's Rust gives `FlashStore` the two
erase pages it rewrites. Nothing compares them. If they overlap, the image
still builds, links and boots; the damage comes later, when a store write
erases code or a reflash writes over the node's identity seed.

For each board this checks that:

* the image region and the store are both inside the part;
* neither reaches into a region something else owns (the dongle's Nordic MBR
  and Open Bootloader);
* the store starts on an erase-page boundary;
* the image region ends before the store begins.

The image region is `memory.x`'s `FLASH`, so the linker already refuses an
image that outgrows it; no build is needed here. What this does not check: the
ESP32, whose layout is `partitions.csv` (one table, which `espflash` itself
validates), and RAM, which is `stack-budget.py`'s job.
"""

import argparse
import dataclasses
import importlib.util
import re
import sys
from pathlib import Path

# `stack-budget.py` already reads `memory.x` and holds each part's real memory.
# It is a script with a hyphenated name, not a module.
_SPEC = importlib.util.spec_from_file_location(
    "stack_budget", Path(__file__).resolve().parent / "stack-budget.py"
)
stack_budget = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(stack_budget)

# `FlashStore` ping-pongs between exactly this many erase pages.
STORE_PAGES = 2

# Flash erase-page size per part, from its reference manual. Only the parts
# whose boards keep a durable store need one.
PAGE_SIZES = {"nrf52840": 4096, "stm32wl55jc": 2048}


@dataclasses.dataclass(frozen=True)
class Board:
    """What a board's layout is checked against, stated independently of the
    two files being checked."""

    chip: str
    """The part, as `stack-budget.py`'s `CHIPS` names it."""

    has_store: bool
    """Whether the board must define a `DURABLE_STORE_BASE`."""

    reserved: tuple = ()
    """`(name, origin, length)` of flash that neither image nor store owns."""


BOARDS = {
    "wayfinder-nrf52840": Board("nrf52840", has_store=True),
    "wayfinder-nrf52840-dongle": Board(
        "nrf52840",
        has_store=True,
        # The PCA10059 ships with these and DFU depends on both; see the
        # board's `memory.x` for why the top reservation is a whole 128 KiB.
        reserved=(
            ("Nordic MBR", 0x0_0000, 0x1000),
            ("Nordic Open Bootloader", 0xE_0000, 128 * 1024),
        ),
    ),
    # A LoRa relay with no identity to keep.
    "wayfinder-stm32f411": Board("stm32f411re", has_store=False),
    "wayfinder-wl55jc": Board("stm32wl55jc", has_store=True),
}

STORE_BASE_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?const[ \t]+DURABLE_STORE_BASE\s*:\s*u32\s*="
    r"\s*([^;]+);",
    re.MULTILINE,
)

# The one name a store base is written in terms of.
PAGE_SIZE_RE = re.compile(r"\bnvmc::PAGE_SIZE(?:\s+as\s+u32)?\b")


def store_bases(source, page):
    """The value of every `DURABLE_STORE_BASE` defined in a Rust `source`.

    Understands integer literals, `+ - *`, parentheses and `nvmc::PAGE_SIZE`
    (as `page`). Anything else raises `ValueError`: a gate that guessed would
    pass layouts it had not read.
    """
    values = []
    for match in STORE_BASE_RE.finditer(source):
        expr = PAGE_SIZE_RE.sub(str(page), match.group(1))
        expr = re.sub(r"(?<=[0-9a-fA-F])_(?=[0-9a-fA-F])", "", expr).strip()
        if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+|[()+\-*\s])+", expr):
            raise ValueError(f"unsupported DURABLE_STORE_BASE {match.group(1)!r}")
        values.append(eval(expr))
    return values


def span(start, end):
    return f"0x{start:08x}..0x{end:08x}"


def layout_errors(image, store, part, reserved, page):
    """Why a layout is unsafe; empty when it is not.

    `image` and `part` are `(origin, length)`, `store` is the store's base
    address or `None`, `reserved` is `(name, origin, length)` triples and
    `page` is the erase-page size.
    """
    errors = []
    part_start, part_end = part[0], part[0] + part[1]
    regions = [("image", image[0], image[0] + image[1])]
    if store is not None:
        regions.append(("durable store", store, store + STORE_PAGES * page))
        if (store - part_start) % page:
            errors.append(
                f"durable store base 0x{store:08x} is not on a {page}-byte page"
            )

    for what, start, end in regions:
        if start < part_start or end > part_end:
            errors.append(
                f"{what} {span(start, end)} is outside the part's "
                f"{span(part_start, part_end)}"
            )
        for name, origin, length in reserved:
            if start < origin + length and origin < end:
                errors.append(
                    f"{what} {span(start, end)} overlaps the {name} "
                    f"{span(origin, origin + length)}"
                )

    if store is not None:
        (_, start, end), (_, store_start, store_end) = regions
        if start < store_end and store_start < end:
            errors.append(
                f"image {span(start, end)} overlaps the durable store "
                f"{span(store_start, store_end)}"
            )
    return errors


def board_errors(root, name):
    """Why the board `bins/<name>` under `root` has an unsafe layout."""
    board = BOARDS[name]
    directory = Path(root) / "bins" / name
    regions = stack_budget.memory_regions((directory / "memory.x").read_text())
    if "FLASH" not in regions:
        return ["memory.x has no FLASH region"]

    # A store is only possible on a part with a known page size, but the
    # constant is searched for everywhere so that a new one cannot go unread.
    page = PAGE_SIZES.get(board.chip)
    try:
        bases = [
            base
            for source in sorted((directory / "src").rglob("*.rs"))
            for base in store_bases(source.read_text(), page or 0)
        ]
    except ValueError as error:
        return [str(error)]
    expected = 1 if board.has_store else 0
    if len(bases) != expected:
        return [
            (
                f"expected {expected} DURABLE_STORE_BASE under src/, found "
                f"{len(bases)}; if the board's layout changed, update BOARDS in "
                f"this script"
            )
        ]

    # The constant is an offset into the part's flash (what `NorFlash` takes),
    # not a bus address; the two differ on the STM32s.
    part = stack_budget.CHIPS[board.chip]["FLASH"]
    store = part[0] + bases[0] if bases else None
    return layout_errors(regions["FLASH"], store, part, board.reserved, page)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="the repository to check (default: this one)",
    )
    root = ap.parse_args(argv).root

    failed = False
    for name in BOARDS:
        errors = board_errors(root, name)
        failed |= bool(errors)
        print(f"{'FAIL' if errors else 'OK':4}  {name}")
        for error in errors:
            print(f"      {error}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
