"""The frame parser behind `just stack-budget`.

The gate is only as good as what it recognises as a stack reservation: a
prologue form it misses reads as a zero-byte frame, and a zero-byte frame
passes any budget. Each case here is an instruction form a real board image
emits.
"""

import importlib.util
from pathlib import Path

import pytest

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


def test_every_memory_x_chip_in_the_table_has_flash_and_ram():
    """A Cortex-M part is checked against its `memory.x`, which declares both.
    The ESP32 has no `memory.x` (`esp-hal` generates `linkall.x`) and its flash
    is an external SPI part, so only its RAM is a fact to check against."""
    for name, chip in stack_budget.CHIPS.items():
        if stack_budget.arch_of(name) == "arm":
            assert set(chip) == {"FLASH", "RAM"}, name
        else:
            assert set(chip) == {"RAM"}, name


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


# --- Xtensa (the ESP32) ------------------------------------------------------
#
# The ESP32 is a windowed-ABI Xtensa LX6, and nothing above recognises it: its
# frame is the immediate of an `entry` instruction, not a `sub sp`, and nearly
# every call is a `callx8` through a register loaded from a literal pool, not a
# `bl <symbol>`. Run unchanged, the ARM parser reads every frame in the image
# as zero and every chain as one function deep, and passes. The listing is GNU
# `xtensa-esp32-elf-objdump -d --no-show-raw-insn`, since the Espressif
# toolchain ships no `llvm-objdump`; every form below is copied from the
# `--release` image of `bins/wayfinder-esp32` or from a probe built with the
# same toolchain.


def xtensa(symbol, *instructions):
    """A GNU `objdump -d --no-show-raw-insn` listing of one Xtensa function."""
    lines = [f"400f3f6c <{symbol}>:"]
    lines += [f"400f3f6c:\t{insn}" for insn in instructions]
    return "\n".join(lines)


def test_xtensa_entry_is_a_frame():
    """The board's main task poll: `entry a1, 0x57d0`, 22,480 bytes."""
    text = xtensa("poll", "entry\ta1, 0x57d0", "s32i\ta8, a1, 0x120")
    assert stack_budget.parse_frames(text, "xtensa") == [("poll", 0x57D0)]


def test_xtensa_decimal_entry_is_a_frame():
    text = xtensa("leaf", "entry\ta1, 32")
    assert stack_budget.parse_frames(text, "xtensa") == [("leaf", 32)]


def test_xtensa_frame_past_the_entry_immediate_is_counted():
    """`entry`'s immediate tops out at 32,760 bytes. Past that LLVM enters with
    a minimal frame and moves `sp` itself, by an amount from the literal pool.
    Read as the `entry` alone, a 40 KB frame would be 32 bytes. The form is the
    probe's, linked so objdump shows the literal's value (0x9c40 = 40,000)."""
    text = xtensa(
        "big",
        "entry\ta1, 32",
        "l32r\ta8, 400d1740 <idle_hook_fn+0x16ec> (9c40 <XT_STK_FRMSZ+0x9b40>)",
        "sub\ta8, a1, a8",
        "movsp\ta1, a8",
    )
    assert stack_budget.parse_frames(text, "xtensa") == [("big", 32 + 40000)]


def test_xtensa_sp_relative_address_is_not_a_frame():
    """`sub aN, a1, aM` without the `movsp a1` computes an address below `sp`;
    it reserves nothing. Nor does a `movsp` whose amount is not known, which
    the image has where a literal pool is decoded as code."""
    text = xtensa(
        "g",
        "entry\ta1, 16",
        "movi\ta8, 64",
        "sub\ta9, a1, a8",
        "movsp\ta7, a15",
        "movsp\ta1, a7",
    )
    assert stack_budget.parse_frames(text, "xtensa") == [("g", 16)]


def test_arm_parser_does_not_read_xtensa_frames():
    """Guards the default: the ARM forms never match an Xtensa listing, which
    is why the ESP32 needs its own parser rather than a wider regex."""
    assert stack_budget.parse_frames(xtensa("poll", "entry\ta1, 0x57d0")) == []


def xchain_of(text, root="poll"):
    return stack_budget.deepest_chain(stack_budget.parse_calls(text, "xtensa"), root)


def test_xtensa_chain_follows_a_direct_call():
    text = "\n".join(
        [
            xtensa("poll", "entry\ta1, 32", "call8\t400d5a24 <callee>"),
            xtensa("callee", "entry\ta1, 0x100"),
        ]
    )
    assert xchain_of(text) == (32 + 0x100, [("poll", 32), ("callee", 0x100)])


def test_xtensa_chain_follows_a_call_through_a_literal():
    """How almost every call in the image is made: the target's address is
    loaded from the literal pool, then `callx8` jumps through the register.
    objdump annotates the loaded value with its symbol."""
    text = "\n".join(
        [
            xtensa(
                "poll",
                "entry\ta1, 32",
                "l32r\ta8, 40080458 <sym_sidata+0x2c> (40080c60 <handler>)",
                "mov.n\ta10, a3",
                "callx8\ta8",
            ),
            xtensa("handler", "entry\ta1, 0x200"),
        ]
    )
    assert xchain_of(text)[0] == 32 + 0x200


def test_xtensa_chain_drops_a_register_overwritten_before_the_call():
    """A register reloaded between the `l32r` and the `callx8` (a vtable load,
    here) no longer holds the literal: following it would invent an edge."""
    text = "\n".join(
        [
            xtensa(
                "poll",
                "entry\ta1, 32",
                "l32r\ta8, 40080458 <sym_sidata+0x2c> (40080c60 <handler>)",
                "l32i.n\ta8, a8, 12",
                "callx8\ta8",
            ),
            xtensa("handler", "entry\ta1, 0x200"),
        ]
    )
    assert xchain_of(text)[0] == 32


def test_xtensa_store_does_not_overwrite_its_source_register():
    """`s32i a8, a1, 0x120` reads a8; its first operand is not a destination."""
    text = "\n".join(
        [
            xtensa(
                "poll",
                "entry\ta1, 32",
                "l32r\ta8, 40080458 <sym_sidata+0x2c> (40080c60 <handler>)",
                "s32i\ta8, a1, 0x120",
                "callx8\ta8",
            ),
            xtensa("handler", "entry\ta1, 0x200"),
        ]
    )
    assert xchain_of(text)[0] == 32 + 0x200


def test_xtensa_chain_ignores_a_target_inside_a_function():
    text = "\n".join(
        [
            xtensa(
                "poll",
                "entry\ta1, 32",
                "call4\t400d5a24 <other+0xc>",
                "j\t400f3f80 <poll+0x14>",
            ),
            xtensa("other", "entry\ta1, 0x40"),
        ]
    )
    assert xchain_of(text)[0] == 32


def test_xtensa_chain_follows_a_tail_jump():
    text = "\n".join(
        [
            xtensa("poll", "entry\ta1, 32", "j\t400d5a24 <tail>"),
            xtensa("tail", "entry\ta1, 0x40"),
        ]
    )
    assert xchain_of(text)[0] == 32 + 0x40


# The bytes after a function's last instruction can be a literal pool, which
# objdump decodes as code and lists under that function. Copied from the ESP32's
# `--release` image built with a firmware key: `Scalar::index` is 24 bytes, and
# the 4,888 after it hold curve25519's constants, some of which read as `entry`.

LITERAL_POOL_LISTING = """\
40112ab8 <index>:
40112ab8:\tentry\ta1, 32
40112abb:\tmovi.n\ta8, 31
40112ac2:\tretw.n
40112ad0:\tand\ta14, a10, a11
40113775:\tentry\ta1, 0x2008
40113881:\tcall8\t400d5a24 <phantom>

40113de8 <asm>:
40113de8:\tentry\ta1, 48
"""


def test_a_literal_pool_after_a_function_is_not_part_of_it():
    listing = stack_budget.drop_literal_pools(
        LITERAL_POOL_LISTING, {0x40112AB8: 0x18, 0x40113DE8: 0}
    )
    assert stack_budget.parse_calls(listing, "xtensa")["index"] == (32, set())


def test_a_function_with_no_size_is_kept_whole():
    """Hand-written assembly may carry no size; dropping it would hide a frame."""
    for sizes in ({0x40113DE8: 0}, {}):
        listing = stack_budget.drop_literal_pools(LITERAL_POOL_LISTING, sizes)
        assert dict(stack_budget.parse_frames(listing, "xtensa"))["asm"] == 48


def test_function_sizes_read_nm_with_sizes():
    """Two names for one address (an alias) keep the longer size."""
    nm = """\
40112ab8 00000018 t index
40112ab8 00000010 T alias
40113de8 T asm
         U imported
"""
    assert stack_budget.function_sizes(nm) == {0x40112AB8: 0x18}


# The stack the ESP32's main task runs on. `esp-rtos` hands cpu0's stack,
# `_stack_end_cpu0.._stack_start_cpu0` as `esp-hal`'s `linkall.x` lays it out,
# to the main task (`esp_rtos::start`), which is where `#[esp_rtos::main]`'s
# executor and so every embassy task poll runs. Values from the release image.


def test_esp32_stack_region_is_cpu0s_stack():
    addrs = {"_stack_start_cpu0": 0x3FFE0000, "_stack_end_cpu0": 0x3FFC6188}
    assert stack_budget.esp32_stack_region(addrs) == (
        0x3FFE0000,
        0x3FFE0000 - 0x3FFC6188,
        "esp-hal linkall.x",
    )


def test_esp32_stack_top_is_checked_against_its_dram():
    ram = stack_budget.CHIPS["esp32"]["RAM"]
    assert stack_budget.stack_top_errors(0x3FFE0000, ram) == []
    # The nRF52840's stack top, which is what a copied table entry would pass.
    assert stack_budget.stack_top_errors(0x20040000, ram)


def test_esp32_is_xtensa_and_the_cortex_m_parts_are_arm():
    assert stack_budget.arch_of("esp32") == "xtensa"
    assert stack_budget.arch_of("nrf52840") == "arm"


def test_esp32s3_is_xtensa_too():
    """LX7, still windowed-ABI: read by `parse_xtensa`, or every frame is zero."""
    assert stack_budget.arch_of("esp32s3") == "xtensa"


def test_esp32s3_stack_region_is_cpu0s_stack():
    """The release image's own `linkall.x` symbols."""
    addrs = {"_stack_start_cpu0": 0x3FCDB700, "_stack_end_cpu0": 0x3FC9F380}
    assert stack_budget.esp32_stack_region(addrs) == (
        0x3FCDB700,
        246_656,
        "esp-hal linkall.x",
    )


def test_esp32s3_stack_top_is_checked_against_its_dram():
    """SRAM1 + SRAM2 on the data bus, 0x3fc88000..0x3fd00000 (S3 TRM)."""
    ram = stack_budget.CHIPS["esp32s3"]["RAM"]
    assert ram == (0x3FC8_8000, 480 * 1024)
    # The release image's `_stack_start_cpu0`.
    assert stack_budget.stack_top_errors(0x3FCD_B700, ram) == []
    # The original ESP32's stack top, which is what a copied entry would pass.
    assert stack_budget.stack_top_errors(0x3FFE_0000, ram)


def test_each_xtensa_part_is_read_with_its_own_binutils():
    """The S3's image through the ESP32's objdump decodes the shared ops but
    is the wrong core configuration; ask for the part's own."""
    assert stack_budget.xtensa_tool("objdump", "esp32") == "xtensa-esp32-elf-objdump"
    assert stack_budget.xtensa_tool("nm", "esp32s3") == "xtensa-esp32s3-elf-nm"


# --- RISC-V (the ESP32-C6) ---------------------------------------------------
#
# The C6 is RV32IMAC, and neither parser above reads it. Its frame is `addi sp,
# sp, -N`, or past the 12-bit immediate's reach a constant built in a register
# and subtracted (`lui a3, 0x3; addi a3, a3, 0x1f0; sub sp, sp, a3`), and a
# call is `auipc ra, X; jalr Y(ra) <sym>`, a tail call `jr Y(t1) <sym>`. The
# ARM parser reads none of that: every frame zero, every chain one deep, and a
# pass. The listing is `llvm-objdump -d --no-show-raw-insn` from the fenix
# toolchain (compressed instructions print uncompressed); every form below is
# copied from the `--release` image of `bins/wayfinder-esp32c6`.


def riscv(symbol, *instructions):
    """An `llvm-objdump -d --no-show-raw-insn` listing of one RISC-V function."""
    lines = [f"4203e98e <{symbol}>:"]
    lines += [f"4203e98e:      \t{insn}" for insn in instructions]
    return "\n".join(lines)


def test_riscv_addi_is_a_frame():
    text = riscv("leaf", "addi\tsp, sp, -0x40", "sw\tra, 0x3c(sp)")
    assert stack_budget.parse_frames(text, "riscv") == [("leaf", 0x40)]


def test_riscv_epilogue_is_not_a_frame():
    """`addi sp, sp, +N` gives the frame back; counting it would double it."""
    text = riscv("leaf", "addi\tsp, sp, -0x40", "addi\tsp, sp, 0x40", "ret")
    assert stack_budget.parse_frames(text, "riscv") == [("leaf", 0x40)]


def test_riscv_frame_past_the_immediate_is_counted():
    """`handle_router`'s prologue as the devShell's nightly builds it (stable's
    constant is 0x280): a 12-bit `addi`, then the rest built in a register,
    0x100 + 0x31f0 bytes in all."""
    text = riscv(
        "handle_router",
        "addi\tsp, sp, -0x100",
        "sw\ts11, 0xcc(sp)",
        "addi\ts0, sp, 0x100",
        "lui\ta3, 0x3",
        "addi\ta3, a3, 0x1f0",
        "sub\tsp, sp, a3",
    )
    assert stack_budget.parse_frames(text, "riscv") == [
        ("handle_router", 0x100 + 0x31F0)
    ]


def test_riscv_li_built_frame_is_counted():
    text = riscv("f", "li\tt0, 0x4", "sub\tsp, sp, t0")
    assert stack_budget.parse_frames(text, "riscv") == [("f", 4)]


def test_riscv_shifted_li_frame_is_counted():
    """A constant too big for `li`'s 12 bits but with nine zero low bits is
    built with a shift, not a `lui`: `handle_router`'s prologue as CI's stable
    built it on PR #476, 0x100 + (0x1b << 9) bytes in all."""
    text = riscv(
        "handle_router",
        "addi\tsp, sp, -0x100",
        "addi\ts0, sp, 0x100",
        "li\ta3, 0x1b",
        "slli\ta3, a3, 0x9",
        "sub\tsp, sp, a3",
    )
    assert stack_budget.parse_frames(text, "riscv") == [
        ("handle_router", 0x100 + (0x1B << 9))
    ]
    assert stack_budget.riscv_listing_errors(text) == []


def test_riscv_shift_of_an_unknown_register_is_still_an_error():
    text = riscv("f", "lw\ta3, 0x0(a0)", "slli\ta3, a3, 0x9", "sub\tsp, sp, a3")
    assert stack_budget.parse_frames(text, "riscv") == []
    assert len(stack_budget.riscv_listing_errors(text)) == 1


def test_riscv_large_epilogue_is_not_a_frame():
    """The same constant added back on the way out."""
    text = riscv(
        "f",
        "lui\ta3, 0x2",
        "addi\ta3, a3, 0x710",
        "sub\tsp, sp, a3",
        "lui\ta1, 0x2",
        "addi\ta1, a1, 0x710",
        "add\tsp, sp, a1",
    )
    assert stack_budget.parse_frames(text, "riscv") == [("f", 0x2710)]


def test_riscv_sp_from_frame_pointer_is_not_a_frame():
    """`addi sp, s0, -N` restores `sp` from the frame pointer
    (`force-frame-pointers`), and the startup code's `auipc sp` sets it: neither
    reserves anything."""
    text = riscv(
        "f",
        "addi\tsp, sp, -0x20",
        "addi\tsp, s0, -0x20",
        "auipc\tsp, 0x6e",
        "addi\tsp, sp, 0x484",
    )
    assert stack_budget.parse_frames(text, "riscv") == [("f", 0x20)]


def test_riscv_register_overwritten_before_the_sub_is_not_a_frame():
    text = riscv("f", "lui\ta3, 0x3", "lw\ta3, 0x0(a0)", "sub\tsp, sp, a3")
    assert stack_budget.parse_frames(text, "riscv") == []


def test_arm_parser_does_not_read_riscv_frames():
    assert stack_budget.parse_frames(riscv("poll", "addi\tsp, sp, -0x40")) == []


def test_riscv_chain_follows_an_auipc_jalr_call():
    text = "\n".join(
        [
            riscv(
                "poll",
                "addi\tsp, sp, -0x40",
                "auipc\tra, 0x1",
                "jalr\t0x456(ra) <callee>",
            ),
            riscv("callee", "addi\tsp, sp, -0x100"),
        ]
    )
    functions = stack_budget.parse_calls(text, "riscv")
    assert stack_budget.deepest_chain(functions, "poll") == (
        0x140,
        [("poll", 0x40), ("callee", 0x100)],
    )


def test_riscv_chain_follows_a_tail_jump():
    text = "\n".join(
        [
            riscv("poll", "addi\tsp, sp, -0x10", "jr\t-0x46a(t1) <tail>"),
            riscv("tail", "addi\tsp, sp, -0x20"),
            riscv("jumped", "addi\tsp, sp, -0x30"),
        ]
    )
    text += "\n" + riscv("j_caller", "j\t0x42022f60 <jumped>")
    functions = stack_budget.parse_calls(text, "riscv")
    assert stack_budget.deepest_chain(functions, "poll")[0] == 0x30
    assert stack_budget.deepest_chain(functions, "j_caller")[0] == 0x30


def test_riscv_chain_ignores_branches_inside_a_function():
    text = riscv(
        "poll",
        "addi\tsp, sp, -0x10",
        "beqz\ta0, 0x4203ea0c <poll+0x7e>",
        "j\t0x4203f724 <poll+0xd96>",
    )
    functions = stack_budget.parse_calls(text, "riscv")
    assert functions["poll"] == (0x10, set())


def test_riscv_chain_does_not_follow_a_register_call():
    """`jalr a0` is a function pointer, unfollowed as on the other parsers."""
    text = riscv("poll", "addi\tsp, sp, -0x10", "jalr\ta0")
    assert stack_budget.parse_calls(text, "riscv")["poll"] == (0x10, set())


def test_esp32c6_is_riscv():
    assert stack_budget.arch_of("esp32c6") == "riscv"


def test_esp32c6_stack_region_is_cpu0s_stack():
    """The release image's own `linkall.x` symbols: the same names the Xtensa
    parts use, so the same region code reads them."""
    addrs = {"_stack_start_cpu0": 0x4086E610, "_stack_end_cpu0": 0x40815FAC}
    assert stack_budget.esp32_stack_region(addrs) == (
        0x4086E610,
        362_084,
        "esp-hal linkall.x",
    )


def test_esp32c6_stack_top_is_checked_against_its_sram():
    """HP SRAM, 512 KiB at 0x40800000 (ESP32-C6 TRM, "System and Memory")."""
    ram = stack_budget.CHIPS["esp32c6"]["RAM"]
    assert ram == (0x4080_0000, 512 * 1024)
    assert stack_budget.stack_top_errors(0x4086_E610, ram) == []
    # The S3's stack top, which is what a copied entry would pass.
    assert stack_budget.stack_top_errors(0x3FCD_B700, ram)


def test_riscv_split_prologue_is_summed():
    """`verify_signature`, on the deepest chain: three `addi`s, 5,264 bytes.
    A parser that kept only the first would lose 3.2 KB and still pass."""
    text = riscv(
        "verify_signature",
        "addi\tsp, sp, -0x7f0",
        "sw\tra, 0x7ec(sp)",
        "addi\tsp, sp, -0x800",
        "addi\tsp, sp, -0x4a0",
    )
    assert stack_budget.parse_frames(text, "riscv") == [("verify_signature", 5264)]


def test_riscv_lui_with_a_negative_addi_is_counted():
    """A low half of 0x800 or more is emitted as a negative `addi` under a
    rounded-up `lui`: 0x3000 - 0x7fc."""
    text = riscv("f", "lui\ta3, 0x3", "addi\ta3, a3, -0x7fc", "sub\tsp, sp, a3")
    assert stack_budget.parse_frames(text, "riscv") == [("f", 0x2804)]


def test_riscv_add_of_a_negative_constant_is_a_frame():
    text = "\n".join(
        [
            riscv("small", "li\tt0, -0x20", "add\tsp, sp, t0"),
            # 0xffffd000 - 0x10: a high-bit `lui`, sign-extended.
            riscv("big", "lui\ta0, 0xffffd", "addi\ta0, a0, -0x10", "add\tsp, sp, a0"),
        ]
    )
    assert dict(stack_budget.parse_frames(text, "riscv")) == {"small": 32, "big": 12304}


def test_riscv_register_state_does_not_cross_a_symbol():
    text = "\n".join([riscv("f", "lui\ta3, 0x3"), riscv("g", "sub\tsp, sp, a3")])
    assert stack_budget.parse_frames(text, "riscv") == []
    assert stack_budget.riscv_listing_errors(text)


def test_riscv_constant_does_not_survive_a_call():
    """The ABI clobbers `a3` across the call, so the `sub` after it is
    unmeasured, not a 0x3000-byte frame."""
    text = riscv(
        "f",
        "lui\ta3, 0x3",
        "auipc\tra, 0x1",
        "jalr\t0x456(ra) <callee>",
        "sub\tsp, sp, a3",
    )
    assert stack_budget.parse_frames(text, "riscv") == []
    assert stack_budget.riscv_listing_errors(text)


def test_riscv_unmeasured_sub_is_an_error():
    """`addi` into a different register drops the constant, and a `sub sp`
    by an unknown amount must fail the gate rather than read as zero bytes."""
    text = riscv("f", "lui\tt0, 0x1", "addi\tt1, t0, 0x5", "sub\tsp, sp, t1")
    errors = stack_budget.riscv_listing_errors(text)
    assert len(errors) == 1 and "f" in errors[0]


def test_riscv_unmeasured_sub_counts_only_under_a_root():
    """Espressif's Wi-Fi blob has two functions with a variable-length array.
    They run on the driver's own task, so they say nothing about this stack;
    the same `sub` anywhere under a task poll still fails."""
    text = "\n".join(
        [
            riscv("poll", "auipc\tra, 0x1", "jalr\t0x456(ra) <callee>"),
            riscv("callee", "auipc\tra, 0x1", "jalr\t0x456(ra) <vla_ours>"),
            riscv("vla_ours", "sub\tsp, sp, a5"),
            riscv("vla_blob", "sub\tsp, sp, a5"),
        ]
    )
    errors = stack_budget.riscv_listing_errors(text, roots=["poll"])
    assert len(errors) == 1 and "vla_ours" in errors[0]
    assert len(stack_budget.riscv_listing_errors(text)) == 2


def test_riscv_measured_listing_has_no_errors():
    text = "\n".join(
        [
            riscv(
                "poll",
                "addi\tsp, sp, -0x100",
                "lui\ta3, 0x3",
                "addi\ta3, a3, 0x280",
                "sub\tsp, sp, a3",
                "auipc\tra, 0x1",
                "jalr\t0x456(ra) <callee>",
                "lui\ta0, 0x3",
                "addi\ta0, a0, 0x280",
                "add\tsp, sp, a0",
            ),
            riscv("callee", "addi\tsp, sp, -0x10"),
        ]
    )
    assert stack_budget.riscv_listing_errors(text) == []


def test_riscv_unnamed_calls_are_an_error():
    """An objdump that does not resolve `auipc ra` + `jalr` leaves every chain
    one function deep, which passes the chain gate at 0%. The real image names
    all but one of 4,673 such jumps."""
    named = [f"jalr\t0x{i:x}(ra) <callee>" for i in range(20)]
    unnamed = [f"jalr\t0x{i:x}(ra)" for i in range(5)]
    assert stack_budget.riscv_listing_errors(riscv("f", *named, "jr\t0x7a(ra)")) == []
    assert stack_budget.riscv_listing_errors(riscv("f", *unnamed))


def test_riscv_outlined_call_is_followed():
    """The machine outliner's `jalr t0, off(t0) <OUTLINED_FUNCTION_N>`."""
    text = "\n".join(
        [
            riscv(
                "f",
                "addi\tsp, sp, -0x10",
                "jalr\tt0, 0x4c6(t0) <OUTLINED_FUNCTION_147>",
            ),
            riscv("OUTLINED_FUNCTION_147", "addi\tsp, sp, -0x20"),
        ]
    )
    functions = stack_budget.parse_calls(text, "riscv")
    assert stack_budget.deepest_chain(functions, "f")[0] == 0x30


def test_riscv_local_label_does_not_split_a_function():
    """`<.Lpcrel_hiN>:` marks an `auipc` inside a function; what follows it
    is still that function's."""
    text = "\n".join(
        [
            riscv("start", "addi\tsp, sp, -0x10"),
            "4080018c <.Lpcrel_hi5>:",
            "4080018c:      \taddi\tsp, sp, -0x20",
            "40800190:      \tjal\t0x408005de <callee>",
        ]
    )
    functions = stack_budget.parse_calls(text, "riscv")
    assert ".Lpcrel_hi5" not in functions
    assert functions["start"] == (0x30, {"callee"})


def test_esp_stack_bottom_is_checked_against_the_chip():
    """The top alone is not enough: a `_stack_end_cpu0` below RAM (or above
    the top) inflates the region, loosening both percentage gates."""
    ram = stack_budget.CHIPS["esp32c6"]["RAM"]
    assert stack_budget.esp_stack_errors(0x4086_E610, 0x4081_5FAC, ram) == []
    assert stack_budget.esp_stack_errors(0x4086_E610, 0x4070_0000, ram)
    assert stack_budget.esp_stack_errors(0x4086_E610, 0x4086_E610, ram)


def test_every_esp_chip_has_a_parser_arch():
    """The ESPs are exactly the chips with no `memory.x` to check, and that
    is decided by `ARCHES`, not by "anything that is not ARM"."""
    assert set(stack_budget.ARCHES) == {"esp32", "esp32s3", "esp32c6"}
    assert all("FLASH" not in stack_budget.CHIPS[chip] for chip in stack_budget.ARCHES)


@pytest.mark.known_bug("wf-nhmy", raises=AssertionError)
def test_chain_through_mutual_recursion_is_not_cut_short():
    """`b` is first reached through `a`, where `a` is already on the path. What
    it costs there must not be reused where `a` is not."""
    functions = {
        "poll": (100, {"b", "z"}),
        "b": (100, {"a", "big"}),
        "a": (3000, {"b"}),
        "big": (20000, set()),
        "z": (10, {"a"}),
    }
    assert (
        stack_budget.deepest_chain(functions, "poll")[0]
        == 100 + 10 + 3000 + 100 + 20000
    )
