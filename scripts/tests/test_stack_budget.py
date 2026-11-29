"""The frame parser behind `just stack-budget`.

The gate is only as good as what it recognises as a stack reservation: a
prologue form it misses reads as a zero-byte frame, and a zero-byte frame
passes any budget. Each case here is an instruction form a real board image
emits.
"""

import importlib.util
from pathlib import Path

# `stack-budget.py` is a script with a hyphenated name, not a module.
_SPEC = importlib.util.spec_from_file_location(
    "stack_budget", Path(__file__).resolve().parent.parent / "stack-budget.py"
)
stack_budget = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(stack_budget)


def disasm(symbol, *instructions):
    """An `llvm-objdump -d --no-show-raw-insn` listing of one function."""
    lines = [f"0800dcdc <{symbol}>:"]
    lines += [f" 800dcdc:      \t{insn}" for insn in instructions]
    return "\n".join(lines)


def test_sub_w_immediate_is_a_frame():
    text = disasm("f", "push\t{r4, r5, r6, r7, lr}", "sub.w\tsp, sp, #0x3d4")
    assert stack_budget.parse_frames(text) == [("f", 0x3D4)]


def test_subw_twelve_bit_immediate_is_a_frame():
    """Thumb-2 `SUBW` — the encoding for an immediate the modified-immediate
    form cannot express, e.g. 0xae4. The STM32WL55 relay's main task poll
    reserves 2,788 bytes this way, and the nRF boards' main task 3,388; both
    used to be read as zero."""
    text = disasm("poll", "push.w\t{r8, r9, r10, r11}", "subw\tsp, sp, #0xae4")
    assert stack_budget.parse_frames(text) == [("poll", 0xAE4)]


def test_split_reservation_is_summed():
    text = disasm("big", "sub.w\tsp, sp, #0x17a00", "sub\tsp, #0x1e4")
    assert stack_budget.parse_frames(text) == [("big", 0x17A00 + 0x1E4)]


def test_sp_relative_address_is_not_a_frame():
    """`sub r0, sp, #n` computes an address below `sp`; it reserves nothing."""
    text = disasm("g", "sub.w\tr0, sp, #0x40")
    assert stack_budget.parse_frames(text) == []


def test_largest_frame_first_across_functions():
    text = "\n".join(
        [
            disasm("small", "sub\tsp, #0x10"),
            disasm("large", "subw\tsp, sp, #0x800"),
        ]
    )
    assert stack_budget.parse_frames(text) == [("large", 0x800), ("small", 0x10)]


# --- `memory.x` against the chip -------------------------------------------
#
# The frame gate measures against the region `memory.x` declares, so a wrong
# `memory.x` makes every number it prints wrong while it still prints OK. The
# STM32F411 image shipped exactly that: the nRF52840's map (flash at the
# 0x0 boot alias, 256 KiB of RAM on a 128 KiB part), a stack top past the end
# of real RAM, and a green gate (design 25 §2.2).

F411_BROKEN_MEMORY_X = """
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 1016K
  RAM : ORIGIN = 0x20000000, LENGTH = 256K
}
"""

DONGLE_MEMORY_X = """
MEMORY
{
  /* SoftDevice S140 and the bootloader sit around this. */
  FLASH : ORIGIN = 0x00001000, LENGTH = 884K
  RAM : ORIGIN = 0x20000008, LENGTH = 256K - 8
}
"""


def test_memory_regions_reads_origin_and_length_expressions():
    assert stack_budget.memory_regions(DONGLE_MEMORY_X) == {
        "FLASH": (0x1000, 884 * 1024),
        "RAM": (0x20000008, 256 * 1024 - 8),
    }


def test_every_chip_in_the_table_has_flash_and_ram():
    for name, chip in stack_budget.CHIPS.items():
        assert set(chip) == {"FLASH", "RAM"}, name


def test_every_board_memory_x_fits_its_chip():
    """The shipped maps, against the table: the check this gate now makes on
    every image, run here without building one."""
    root = Path(__file__).resolve().parent.parent.parent
    boards = {
        "wayfinder-nrf52840": "nrf52840",
        "wayfinder-nrf52840-dongle": "nrf52840",
        "wayfinder-stm32f411": "stm32f411re",
        "wayfinder-wl55jc": "stm32wl55jc",
    }
    for board, chip in boards.items():
        regions = stack_budget.memory_regions(
            (root / "bins" / board / "memory.x").read_text()
        )
        for name, chip_region in stack_budget.CHIPS[chip].items():
            assert stack_budget.region_errors(name, regions[name], chip_region) == [], (
                board
            )


def test_region_inside_the_chip_has_no_errors():
    regions = stack_budget.memory_regions(DONGLE_MEMORY_X)
    assert (
        stack_budget.region_errors("RAM", regions["RAM"], (0x20000000, 256 * 1024))
        == []
    )


def test_f411_broken_ram_is_refused():
    """256 KiB declared on the F411's 128 KiB."""
    regions = stack_budget.memory_regions(F411_BROKEN_MEMORY_X)
    errors = stack_budget.region_errors("RAM", regions["RAM"], (0x20000000, 128 * 1024))
    assert len(errors) == 1
    assert "RAM" in errors[0] and "0x20040000" in errors[0]


def test_f411_broken_flash_origin_is_refused():
    """Flash at the 0x0 boot alias, on a part whose flash is at 0x08000000."""
    regions = stack_budget.memory_regions(F411_BROKEN_MEMORY_X)
    errors = stack_budget.region_errors(
        "FLASH", regions["FLASH"], (0x08000000, 512 * 1024)
    )
    assert errors and "FLASH" in errors[0]


def test_stack_top_past_the_chip_is_refused():
    """The symptom the F411 image printed and the gate let through."""
    assert stack_budget.stack_top_errors(0x20040000, (0x20000000, 128 * 1024))
    assert stack_budget.stack_top_errors(0x20020000, (0x20000000, 128 * 1024)) == []


# --- the call chain under a task poll --------------------------------------
#
# A small poll frame says nothing about what the task calls. The STM32WL55
# relay passed every check above while its boot path used 31 KB of a 36 KB
# stack: one ordinary function under `main`'s poll reserved 23,212 bytes, and
# it called certificate verification from there.


def calls(symbol, target):
    """A branch to another function, as `llvm-objdump` prints one."""
    return f"{symbol}\t0x8001000 <{target}> @ imm = #0x10"


def chain_of(text, root="poll"):
    return stack_budget.deepest_chain(stack_budget.parse_calls(text), root)


def test_chain_sums_the_deepest_path():
    text = "\n".join(
        [
            disasm("poll", "sub\tsp, #0x10", calls("bl", "shallow"), calls("bl", "a")),
            disasm("shallow", "sub\tsp, #0x20"),
            disasm("a", "sub.w\tsp, sp, #0x100", calls("bl", "b")),
            disasm("b", "subw\tsp, sp, #0x800"),
        ]
    )
    assert chain_of(text) == (
        0x10 + 0x100 + 0x800,
        [("poll", 0x10), ("a", 0x100), ("b", 0x800)],
    )


def test_chain_counts_pushed_registers():
    """Four bytes a core register and eight a `d` register. The poll-frame gate
    ignores these; over a deep chain they add up."""
    text = disasm(
        "poll",
        "push\t{r4, r5, r6, r7, lr}",
        "push.w\t{r8, r9, r10, r11}",
        "str\tr8, [sp, #-4]!",
        "vpush\t{d8, d9}",
    )
    assert chain_of(text)[0] == 5 * 4 + 4 * 4 + 4 + 2 * 8


def test_chain_follows_a_tail_call():
    text = "\n".join(
        [
            disasm("poll", calls("b.w", "tail")),
            disasm("tail", "sub\tsp, #0x40"),
        ]
    )
    assert chain_of(text)[0] == 0x40


def test_chain_ignores_a_branch_inside_a_function():
    text = "\n".join(
        [
            disasm("poll", calls("bne", "other+0x1c"), calls("b", "poll+0x4")),
            disasm("other", "sub\tsp, #0x40"),
        ]
    )
    assert chain_of(text)[0] == 0


def test_chain_terminates_on_recursion():
    """A cycle is counted once round: a static sum cannot know its depth."""
    text = "\n".join(
        [
            disasm("poll", "sub\tsp, #0x10", calls("bl", "a")),
            disasm("a", "sub\tsp, #0x20", calls("bl", "b")),
            disasm("b", "sub\tsp, #0x40", calls("bl", "a")),
        ]
    )
    assert chain_of(text)[0] == 0x70
