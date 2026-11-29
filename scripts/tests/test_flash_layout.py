"""The flash-layout gate: `scripts/flash-layout.py`.

A board whose image region and durable store overlap builds, links and boots:
the damage is done later, by a store write over code or a reflash over the
node's identity. Nothing but this reads the two numbers together.
"""

import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# `flash-layout.py` is a script with a hyphenated name, not a module.
_SPEC = importlib.util.spec_from_file_location(
    "flash_layout", ROOT / "scripts" / "flash-layout.py"
)
flash_layout = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(flash_layout)

K = 1024
PART = (0, 1024 * K)


def errors(image, store=None, part=PART, reserved=(), page=4 * K):
    return flash_layout.layout_errors(image, store, part, reserved, page)


def test_image_below_the_store_is_fine():
    assert errors(image=(0, 1016 * K), store=1016 * K) == []


def test_image_reaching_into_the_store_is_an_error():
    [error] = errors(image=(0, 1020 * K), store=1016 * K)
    assert "image" in error and "durable store" in error


def test_image_past_the_part_is_an_error():
    [error] = errors(image=(4 * K, 1024 * K))
    assert "image" in error and "outside the part" in error


def test_store_past_the_part_is_an_error():
    """The store is two pages: its base being inside the part is not enough."""
    [error] = errors(image=(0, 512 * K), store=1020 * K)
    assert "durable store" in error and "outside the part" in error


def test_store_off_a_page_boundary_is_an_error():
    [error] = errors(image=(0, 512 * K), store=1000 * K + 1)
    assert "page" in error


@pytest.mark.parametrize(
    "image, store, what",
    [
        ((0, 512 * K), None, "image"),
        ((4 * K, 512 * K), 896 * K, "durable store"),
    ],
)
def test_reaching_into_a_reserved_region_is_an_error(image, store, what):
    reserved = (("MBR", 0, 4 * K), ("bootloader", 896 * K, 128 * K))
    [error] = errors(image=image, store=store, reserved=reserved)
    assert what in error and ("MBR" in error or "bootloader" in error)


@pytest.mark.parametrize(
    "expr, expected",
    [
        ("(1024 * 1024) - 2 * nvmc::PAGE_SIZE as u32", 1016 * K),
        ("0xE_0000 - 2 * nvmc::PAGE_SIZE as u32", 0xDE000),
        ("256 * 1024 - 2 * 2048", 252 * K),
    ],
)
def test_store_base_forms_the_boards_use(expr, expected):
    source = f"pub const DURABLE_STORE_BASE: u32 = {expr};\n"
    assert flash_layout.store_bases(source, page=4 * K) == [expected]


def test_a_commented_out_store_base_is_not_one():
    source = "// const DURABLE_STORE_BASE: u32 = 0;\n"
    assert flash_layout.store_bases(source, page=4 * K) == []


def test_an_unreadable_store_base_is_an_error_not_a_guess():
    source = "const DURABLE_STORE_BASE: u32 = FLASH_END - 8192;\n"
    with pytest.raises(ValueError, match="FLASH_END"):
        flash_layout.store_bases(source, page=4 * K)


def test_every_board_with_a_linker_script_is_gated():
    """A new board must be added to the table, not silently skipped."""
    boards = {p.parent.name for p in ROOT.glob("bins/*/memory.x")}
    assert boards == set(flash_layout.BOARDS)


def test_the_boards_in_this_tree_pass(capsys):
    assert flash_layout.main(["--root", str(ROOT)]) == 0, capsys.readouterr().out


def copy_board(tmp_path, name):
    shutil.copytree(
        ROOT / "bins" / name,
        tmp_path / "bins" / name,
        ignore=shutil.ignore_patterns("target"),
    )
    return tmp_path / "bins" / name


def rewrite(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


def test_growing_a_boards_image_over_its_store_is_caught(tmp_path):
    board = copy_board(tmp_path, "wayfinder-nrf52840")
    rewrite(board / "memory.x", "LENGTH = 1016K", "LENGTH = 1024K")
    [error] = flash_layout.board_errors(tmp_path, "wayfinder-nrf52840")
    assert "durable store" in error


def test_a_board_that_lost_its_store_constant_is_caught(tmp_path):
    board = copy_board(tmp_path, "wayfinder-wl55jc")
    rewrite(board / "src" / "identity.rs", "const DURABLE_STORE_BASE", "const BASE")
    [error] = flash_layout.board_errors(tmp_path, "wayfinder-wl55jc")
    assert "DURABLE_STORE_BASE" in error


def test_a_store_on_a_board_listed_without_one_is_caught(tmp_path):
    """The F411 has no store today; one appearing must be gated, so the table
    has to learn its page size first."""
    board = copy_board(tmp_path, "wayfinder-stm32f411")
    (board / "src" / "identity.rs").write_text(
        "const DURABLE_STORE_BASE: u32 = 0x0806_0000;\n"
    )
    [error] = flash_layout.board_errors(tmp_path, "wayfinder-stm32f411")
    assert "DURABLE_STORE_BASE" in error
