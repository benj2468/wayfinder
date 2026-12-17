#!/usr/bin/env python3
"""Static stack-budget check for a bare-metal embassy image.

Answers, from the linked ELF alone, a question that used to need hardware:
*is this firmware reserving stack it can never give back?*

Under `flip-link` the stack is exactly what `memory.x` leaves below the statics
(`_stack_start` minus `ORIGIN(RAM)`), and every function's frame is the
`sub sp, #N` its prologue executes. Both are static facts.

The gate is on **`TaskStorage::<..>::poll` frames specifically**, not on frames
in general, and the distinction is the whole point. An ordinary function may
reserve a lot and be fine, because it returns. A task's `poll` does not: it
sits underneath the entire body of that task for as long as the task runs, so
every byte it reserves is subtracted from what every frame the task will ever
push has left. A large one is therefore a permanent tax, not a transient peak.

That is exactly how the nRF52840 DK overflowed. A board wrapped
`wayfinder_nrf::node::run` in its own `#[embassy_executor::task]` that awaited
it; `.await`ing a foreign `async fn` makes its future a field of the outer
coroutine, and rustc built that ~62 KB future in a stack temporary and
`memcpy`d it in. The temporary belonged to the wrapper's poll prologue, so it
stayed reserved for the life of the node. 62,720 + the run body's 28,032 +
`Driver::with_capacities`' 26,624 came to 117,376 against a 112,600-byte stack,
ran off the bottom of RAM into the SoftDevice's reserved region, and died as
`NRF_FAULT_ID_APP_MEMACC` with a clean-looking bring-up log.

Verified against the shape it exists for, not just reasoned about: restoring
the pre-fix board wrapper (`#[task] async fn node` awaiting `node::run`) and
re-running this puts 68,320 bytes in that wrapper's `TaskStorage::poll` and
exits 1. The wrapper's coroutine is inlined into its own poll, which is why the
symbol matches.

The blind spot that leaves: when the `#[task]` lives in a *library* (as
`node::run` now does), rustc emits its body as a separate
`___run_task_inner_function0` and the poll is only a trampoline — so in the
fixed image the gated poll frames are 24-100 bytes while the body carries
29,060. That body frame is deliberately not gated: it is a transient per-poll
peak, not a reservation held for the task's life, and it is the same category
as `write_in_place` below. But it does mean this gate bounds the *permanent*
tax only, never total stack depth. Nothing here would catch the ~56 KB chain
(`___run_task_inner_function0` + `Driver::run`) growing until it overflowed;
that needs a call-graph tool or the board's own `stack::report()` high-water.

Note what this deliberately does *not* flag: `UninitCell::write_in_place` still
carries a ~62 KB frame in the fixed image, because that is where the future is
now built — but it is called from a task that completes at boot, so the frame
is gone before the node runs. A blanket per-function cap fails the healthy
image on that frame and teaches everyone to ignore the check. Gating on task
polls separates the permanent reservation from the transient peak.

The budget is a share of the stack rather than a fixed byte count, because a
task poll frame is *overhead*: it holds the coroutine and whatever the body
could not keep in the task pool, while the body's own chain is what does the
work. A task allowed a large share of the region has left the body nothing.
8% is loose enough for a board whose main task legitimately carries a few KB
(the STM32F411 sits at ~5 KB of its 124,748, with a 97 KB body chain on top
that still fits) and roughly 7x tighter than the frame that actually failed.

Set the percentage per board if one has a reason; do not raise it to make a
red pipeline green without first checking the body chain still fits under it.

**The overhead model above does not hold for every board, and the `justfile`
carries the exception.** Where a task body inlines wholesale into its own poll
-- which is what the nRF images do in `--release`, where the compiled poll makes
no calls at all -- the poll frame *is* the body rather than overhead on top of
it, so measuring it against a share meant for overhead compares two different
things. Those boards pass `--task-poll-pct` with the arithmetic written out
beside the recipe. The `24-100` and `29,060` figures quoted above are
`debug`-image measurements from before the gate read `--release`; treat them as
history rather than as what this prints today.

**Every number above is a share of the region `memory.x` declares**, so the
gate first checks `memory.x` against the part itself (`--chip`, looked up in
`CHIPS`) and the linked `_stack_start` against the part's real RAM. Without
that it once printed OK on the STM32F411 image while reporting a stack top of
`0x20040000` — the nRF52840's map, 128 KiB past the end of the F411's RAM
(design 25 §2.2).

**The chain under each task poll is gated too** (`--chain-pct`, default 60%):
the deepest path of direct calls from any `TaskStorage::poll`, adding every
frame on it. A small poll frame says nothing about what the task calls, and the
STM32WL55 relay passed the poll gate while its boot path used 31,500 bytes of a
36,752-byte stack, most of it one function building the driver and then copying
it out. The fixed image sits at 42%, the nRF images at 34% and the F411 at 19%,
so 60% leaves room to grow and still fails the shape that was there. It is a
lower bound (no calls through a register, no interrupt frames), which is why
the budget is well short of 100%.

**The Espressif Xtensa parts (`--chip esp32`, `--chip esp32s3`) are read
differently, and the difference is not cosmetic.** Both are windowed-ABI Xtensa: a frame is `entry a1, N` rather than
`sub sp`, and nearly every call is `callx8` through a register an `l32r` loaded
from the literal pool rather than a `bl <symbol>`. The ARM parser run on that
listing finds no frames and no calls, so it passes any image. `parse_xtensa`
reads both forms, from Espressif's GNU objdump (the esp toolchain has no
`llvm-objdump`). There is no `memory.x` either: the stack is cpu0's, bounded by
`linkall.x`'s `_stack_end_cpu0`/`_stack_start_cpu0`, which `esp-rtos` gives its
main task, and the top is checked against the die's DRAM.

What this does not replace: a worst-case call-graph sum (`cargo-call-stack`),
which needs nightly and resolves the executor's indirect task dispatch badly,
and the board's own `stack::report()` high-water, which is the ground truth but
needs hardware and only speaks after the fact.
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys

# A stack reservation: `sub sp, #n`, `sub.w sp, sp, #n`, and Thumb-2's `subw
# sp, sp, #n` -- the 12-bit-immediate encoding the compiler picks when `n` is
# not expressible as a modified immediate (0xae4 is not; 0x3d4 is). Missing a
# form is not a harmless blind spot: that frame reads as zero bytes and passes
# any budget, which is how a 2,788-byte and two 3,388-byte task polls went
# unmeasured. `scripts/tests/test_stack_budget.py` pins each form.
FRAME_RE = re.compile(r"\bsubw?(?:\.w)?\s+sp, (?:sp, )?#(0x[0-9a-f]+|\d+)\b")
SYMBOL_RE = re.compile(r"^[0-9a-f]+ <(.+)>:$")

# `TaskStorage::<F>::poll`, in the v0 mangling embassy-executor is built with.
TASK_POLL_RE = re.compile(r"TaskStorage.*4poll")


# Each part's real memory, as `(origin, length)`: the independent fact a
# `memory.x` is checked against. Cross-checked against `probe-rs chip info`
# (which reads the vendor's CMSIS pack) as well as the datasheets; add a part
# here when a board for it is added, from those sources and not from another
# board's `memory.x`, which is how the F411 got the nRF52840's map.
CHIPS = {
    # nRF52840: 1 MiB flash at 0, 256 KiB RAM at 0x20000000 (both nRF boards).
    "nrf52840": {"FLASH": (0x0000_0000, 1024 * 1024), "RAM": (0x2000_0000, 256 * 1024)},
    # STM32F411RE: 512 KiB flash at 0x08000000 (0x0 is only a boot alias,
    # which probe-rs will not program), 128 KiB RAM.
    "stm32f411re": {
        "FLASH": (0x0800_0000, 512 * 1024),
        "RAM": (0x2000_0000, 128 * 1024),
    },
    # STM32WL55JC: 256 KiB flash; RAM is SRAM1 + SRAM2, two contiguous 32 KiB
    # banks — all 64 KiB is the CM4's only while the CM0+ is never released.
    "stm32wl55jc": {
        "FLASH": (0x0800_0000, 256 * 1024),
        "RAM": (0x2000_0000, 64 * 1024),
    },
    # ESP32 (the original, Xtensa LX6): internal SRAM1 + SRAM2 as the data bus
    # sees them, 0x3ffae000..0x40000000, 328 KiB (ESP32 TRM, "Embedded Memory").
    # `esp-hal` gives the application 0x3ffb0000..0x3ffe0000 of it; the rest is
    # ROM and Bluetooth reservations. RAM only: there is no `memory.x` to check
    # (`esp-hal` generates `linkall.x`), and flash is an external SPI part
    # behind the MMU, not a range on the die.
    "esp32": {"RAM": (0x3FFA_E000, 328 * 1024)},
    # ESP32-S3 (Xtensa LX7): internal SRAM1 + SRAM2 as the data bus sees them,
    # 0x3fc88000..0x3fd00000, 480 KiB (ESP32-S3 TRM, "System and Memory").
    # SRAM0, below it, is instruction-bus only. RAM only, as for the ESP32.
    "esp32s3": {"RAM": (0x3FC8_8000, 480 * 1024)},
    # ESP32-C6 (RISC-V, RV32IMAC): HP SRAM, 512 KiB at 0x40800000, one range on
    # both buses (ESP32-C6 TRM, "System and Memory"). The LP SRAM at 0x50000000
    # is the low-power core's and holds no stack of ours. RAM only, as for the
    # Xtensa parts: `esp-hal` generates `linkall.x` here too.
    "esp32c6": {"RAM": (0x4080_0000, 512 * 1024)},
}

# The instruction set each part's image is disassembled as. Everything not
# named here is a Cortex-M (Thumb-2) part.
ARCHES = {"esp32": "xtensa", "esp32s3": "xtensa", "esp32c6": "riscv"}


def arch_of(chip):
    """`"xtensa"`, `"riscv"` or `"arm"`: which frame and call parser reads
    `chip`'s image."""
    return ARCHES.get(chip, "arm")


def is_espressif(arch):
    """Whether an image of this arch is an `esp-hal` one: no `memory.x`, and a
    stack bounded by `linkall.x`'s cpu0 symbols instead. Every non-ARM part
    here is an ESP."""
    return arch != "arm"


# One `NAME : ORIGIN = <expr>, LENGTH = <expr>` line of a `MEMORY` block.
REGION_RE = re.compile(
    r"^\s*(\w+)\s*(?:\([a-z!]*\))?\s*:\s*ORIGIN\s*=\s*([^,]+),\s*LENGTH\s*=\s*([^\n/]+)",
    re.MULTILINE | re.IGNORECASE,
)


def parse_size(expr):
    """A linker-script size or address expression: hex/decimal literals with
    optional `K`/`M` suffixes, joined by `+ - *` (e.g. `256K - 8`).

    Evaluated only after a whitelist check, so a `memory.x` cannot run
    anything; an expression outside that grammar is an error, not a guess.
    """
    expr = expr.strip()
    if not re.fullmatch(r"[0-9a-fxkm+\-*\s]+", expr, re.IGNORECASE):
        raise ValueError(f"unsupported size expression {expr!r}")

    def literal(m):
        value, suffix = m.group(1), m.group(2).upper()
        return str(int(value, 0) * {"": 1, "K": 1024, "M": 1024 * 1024}[suffix])

    return eval(
        re.sub(r"\b(0x[0-9a-f]+|\d+)([KM]?)\b", literal, expr, flags=re.IGNORECASE)
    )


def memory_regions(text):
    """Every region of a `memory.x`'s `MEMORY` block, as `{name: (origin, length)}`."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return {
        m.group(1): (parse_size(m.group(2)), parse_size(m.group(3)))
        for m in REGION_RE.finditer(text)
    }


def region_errors(name, region, chip):
    """Why `memory.x`'s `region` is not inside the chip's `chip` range, if it
    is not. Empty when it fits."""
    origin, length = region
    chip_origin, chip_length = chip
    end, chip_end = origin + length, chip_origin + chip_length
    if origin < chip_origin or end > chip_end:
        return [
            (
                f"memory.x {name} is 0x{origin:08x}..0x{end:08x}, outside the chip's "
                f"0x{chip_origin:08x}..0x{chip_end:08x}"
            )
        ]
    return []


def stack_top_errors(top, chip_ram):
    """Why the image's `_stack_start` is not inside the chip's RAM, if it is not.

    Asked of the linked image as well as of `memory.x`, since the image is what
    actually runs: a stack top past real RAM faults on the first push.
    """
    chip_origin, chip_length = chip_ram
    if not chip_origin < top <= chip_origin + chip_length:
        return [
            (
                f"stack top 0x{top:08x} is outside the chip's RAM "
                f"0x{chip_origin:08x}..0x{chip_origin + chip_length:08x}"
            )
        ]
    return []


def ram_origin(memory_x):
    """`ORIGIN(RAM)` as written in `memory.x`, before flip-link rewrites it.

    Read from the board's linker script rather than the final image on purpose:
    by the last link flip-link has set `ORIGIN(RAM)` equal to `_stack_start`,
    which would collapse the measured region to nothing. Same reason
    `wayfinder_nrf::stack::paint` takes the floor as an argument.
    """
    with open(memory_x) as f:
        regions = memory_regions(f.read())
    if "RAM" not in regions:
        sys.exit(f"{memory_x}: no RAM region found")
    return regions["RAM"][0]


def xtensa_tool(name, chip):
    """Espressif's GNU binutil `name` for `chip`, by the name `espup` installs.

    Per part rather than always the ESP32's: each is built for its own core
    configuration, and while the S3's windowed `entry`/`callx8` decode the same
    under either, the right one is no harder to ask for.
    """
    return f"xtensa-{chip}-elf-{name}"


def find_tool(name, arch="arm", chip=None):
    """Locate `llvm-<name>`, preferring the one shipped with this toolchain.

    `llvm-tools-preview` puts them under the rustc sysroot, which is what the
    CI image installs; `cargo-binutils`' `rust-<name>` shims are not there and
    are only a fallback for a dev box that has them on `PATH`.

    An Xtensa image is read with Espressif's GNU binutils instead: the esp
    toolchain ships no `llvm-objdump`, and the stock one has no Xtensa backend.
    `esp-env` (the `justfile`'s wrapper) puts them on `PATH`.
    """
    if arch == "xtensa":
        tool = xtensa_tool(name, chip)
        if shutil.which(tool):
            return tool
        sys.exit(f"no {tool} on PATH: run this under `esp-env` (just esp-toolchain)")
    try:
        sysroot = subprocess.run(
            ["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True
        ).stdout.strip()
        for path in glob.glob(f"{sysroot}/lib/rustlib/*/bin/llvm-{name}"):
            return path
    except (OSError, subprocess.CalledProcessError):
        pass
    for candidate in (f"llvm-{name}", f"rust-{name}"):
        if shutil.which(candidate):
            return candidate
    sys.exit(f"no llvm-{name} found: install the llvm-tools-preview component")


def run_tool(tool, *args):
    return subprocess.run(
        [tool, *args], capture_output=True, text=True, check=True
    ).stdout


def symbols(nm, elf, wanted):
    """Addresses of the linker symbols bounding the stack and the statics."""
    found = {}
    for line in run_tool(nm, elf).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] in wanted:
            found[parts[2]] = int(parts[0], 16)
    missing = wanted - found.keys()
    if missing:
        sys.exit(
            f"{elf}: missing {', '.join(sorted(missing))}; is this the right --chip?"
        )
    return found


def stack_region(nm, elf, memory_x):
    """The bytes the stack actually has, and which linker layout produced them.

    Two layouts, and the image is asked rather than a build flag — the same
    check `wayfinder_nrf::stack::paint` makes, for the same reason: dropping
    the `linker = "flip-link"` line is a one-line change nothing else notices.

    With `flip-link` the statics sit above the stack, so the stack runs from
    `_stack_start` down to the board's true `ORIGIN(RAM)` — which has to come
    from `memory.x`, since by the final link flip-link has rewritten
    `ORIGIN(RAM)` to equal `_stack_start`. Without it, `cortex-m-rt`'s default
    puts the stack at the top of RAM growing down toward `.bss`, so the room it
    has is `_stack_start` minus `__ebss`.
    """
    addrs = symbols(nm, elf, {"_stack_start", "__sbss", "__ebss"})
    top = addrs["_stack_start"]
    if addrs["__sbss"] >= top:
        return top, top - ram_origin(memory_x), "flip-link"
    return top, top - addrs["__ebss"], "cortex-m-rt default"


def esp32_stack_region(addrs):
    """An Xtensa ESP main task's stack, from `esp-hal`'s `linkall.x` symbols.

    `esp_rtos::start` hands cpu0's stack, `_stack_end_cpu0` up to
    `_stack_start_cpu0`, to its main task, and that is where
    `#[esp_rtos::main]`'s embassy executor, and so every task poll, runs. The
    linker gives the stack whatever DRAM the statics leave, so this moves with
    every static added.
    """
    top = addrs["_stack_start_cpu0"]
    return top, top - addrs["_stack_end_cpu0"], "esp-hal linkall.x"


def parse_frames(disassembly, arch="arm"):
    """Each function's stack reservations summed, largest first, from an
    `objdump -d --no-show-raw-insn` listing.

    Not strictly the prologue: a prologue may split its reservation across two
    `sub sp` instructions (the STM32 image does — `#0x17a00` then `#0x1e4`), so
    every match in the function is accumulated. A later, non-prologue `sub sp`
    is therefore counted too, which over-states rather than under-states — the
    safe direction for a gate.
    """
    if arch in ("xtensa", "riscv"):
        parse = parse_xtensa if arch == "xtensa" else parse_riscv
        found = {
            name: frame for name, (frame, _) in parse(disassembly).items() if frame
        }
        return sorted(found.items(), key=lambda kv: -kv[1])
    found, symbol = {}, "<unknown>"
    for line in disassembly.splitlines():
        sym = SYMBOL_RE.match(line)
        if sym:
            symbol = sym.group(1)
            continue
        hit = FRAME_RE.search(line)
        if hit:
            # A prologue can split its reservation across two `sub`s.
            found[symbol] = found.get(symbol, 0) + int(hit.group(1), 0)
    return sorted(found.items(), key=lambda kv: -kv[1])


# A register save: `push`/`push.w`/`stmdb sp!`, `vpush`, and the single-register
# `str rN, [sp, #-4]!`. Counted for chains only: the poll gate's budgets were
# derived from `sub sp` alone.
PUSH_RE = re.compile(r"\t(?:push(?:\.w)?\s+|stmdb(?:\.w)?\s+sp!,\s*)\{([^}]*)\}")
VPUSH_RE = re.compile(r"\tvpush\s+\{([^}]*)\}")
STR_PUSH_RE = re.compile(r"\tstrd?(?:\.w)?\s.*\[sp, #-(0x[0-9a-f]+|\d+)\]!")

# A branch naming a symbol: a call, a tail call, or (when the target carries a
# `+0x..` offset) a jump within a function.
BRANCH_RE = re.compile(r"\tb[a-z]{0,2}(?:\.[wn])?\s+0x[0-9a-f]+ <(.+)>(?:\s*@.*)?$")
OFFSET_RE = re.compile(r"\+0x[0-9a-f]+$")


def register_count(listing):
    """How many registers `{r4, r5, lr}` or `{d8-d11}` names."""
    count = 0
    for item in listing.split(","):
        low, _, high = item.strip().partition("-")
        count += int(high[1:]) - int(low[1:]) + 1 if high else 1
    return count


def parse_calls(disassembly, arch="arm"):
    """Every function in a listing as `{symbol: (frame bytes, callees)}`."""
    if arch == "xtensa":
        return parse_xtensa(disassembly)
    if arch == "riscv":
        return parse_riscv(disassembly)
    frames, callees, symbol = {}, {}, None
    for line in disassembly.splitlines():
        if sym := SYMBOL_RE.match(line):
            symbol = sym.group(1)
            frames[symbol], callees[symbol] = 0, set()
        elif symbol is None:
            continue
        elif hit := FRAME_RE.search(line) or STR_PUSH_RE.search(line):
            frames[symbol] += int(hit.group(1), 0)
        elif hit := PUSH_RE.search(line):
            frames[symbol] += 4 * register_count(hit.group(1))
        elif hit := VPUSH_RE.search(line):
            frames[symbol] += 8 * register_count(hit.group(1))
        elif hit := BRANCH_RE.search(line):
            target = hit.group(1)
            if target != symbol and not OFFSET_RE.search(target):
                callees[symbol].add(target)
    return {name: (frames[name], callees[name]) for name in frames}


# Xtensa, windowed ABI, as GNU `objdump -d --no-show-raw-insn` prints it:
# `400f3f6c:\tentry\ta1, 0x57d0`.
XT_INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+([a-z][\w.]*)\s*(.*)$")
# `l32r a8, <literal address> [<sym>] (<value> [<sym>])`: the value loaded, and
# the symbol objdump names it by when it is an address.
XT_L32R_RE = re.compile(r"\((?P<value>[0-9a-f]+)(?: <(?P<sym>[^>]+)>)?\)\s*$")
XT_TARGET_RE = re.compile(r"<([^>]+)>\s*$")
# Instructions whose first operand is read, not written: stores, branches,
# calls, and the few special-register and barrier forms. Anything else that
# names a register first is taken to overwrite it.
XT_NO_DEST_RE = re.compile(
    r"^(?:s8i|s16i|s32i|s32e|s32ri|ssi|ssx|ssip|ssxp|b|j|call|ret|entry|wsr|wur|"
    r"wer|wfr|isync|dsync|esync|rsync|memw|extw|nop)"
)


def parse_xtensa(disassembly):
    """Every function in an Xtensa listing as `{symbol: (frame bytes, callees)}`.

    **The frame** is `entry a1, N`'s immediate, which on the windowed ABI is
    the whole reservation, register save area included. That immediate tops
    out at 32,760, so a larger frame enters with 32 and then moves `sp` itself:
    `l32r aT, <N>; sub aT, a1, aT; movsp a1, aT`. Both are added, which
    over-states by the 32: the safe direction. A `movsp a1` whose amount was
    not loaded in that shape is not counted; the image has those only where a
    literal pool is decoded as code.

    **The callees** are `callN <sym>` and `j <sym>` targets, and `callxN aR`
    where `aR` was last written by an `l32r` of a symbol's address: almost
    every call in the image is made that way, since a `callN` reaches only
    +/-512 KiB. Every other write to `aR` (a vtable load, a `mov`) forgets it,
    so a call through a function pointer is not followed, as on ARM.
    """
    functions, symbol, regs, subs = {}, None, {}, {}
    for line in disassembly.splitlines():
        if sym := SYMBOL_RE.match(line):
            symbol = sym.group(1)
            functions[symbol] = [0, set()]
            regs, subs = {}, {}
            continue
        if symbol is None or not (insn := XT_INSN_RE.match(line)):
            continue
        mnemonic, operands = insn.group(1), insn.group(2).strip()
        ops = [op.strip() for op in operands.split(",")]
        entry = functions[symbol]

        target = None
        if mnemonic == "entry" and ops[0] == "a1":
            entry[0] += int(ops[1], 0)
        elif mnemonic == "movsp" and ops[0] == "a1" and ops[1] in subs:
            entry[0] += subs.pop(ops[1])
        elif mnemonic.startswith("callx"):
            target = regs.get(ops[0], (None, None))[1]
        elif (mnemonic.startswith("call") or mnemonic == "j") and (
            hit := XT_TARGET_RE.search(operands)
        ):
            target = hit.group(1)
        if target and target != symbol and not OFFSET_RE.search(target):
            entry[1].add(target)

        if XT_NO_DEST_RE.match(mnemonic) or not ops[0].startswith("a"):
            continue
        # Read the sources before the destination is forgotten: the large-frame
        # form is `sub a8, a1, a8`.
        dest, loaded, moved = ops[0], None, None
        if mnemonic == "l32r" and (hit := XT_L32R_RE.search(operands)):
            loaded = (int(hit.group("value"), 16), hit.group("sym"))
        elif mnemonic in ("movi", "movi.n"):
            loaded = (int(ops[1], 0), None)
        elif mnemonic == "sub" and ops[1] == "a1" and ops[2] in regs:
            moved = regs[ops[2]][0]
        regs.pop(dest, None)
        subs.pop(dest, None)
        if loaded is not None:
            regs[dest] = loaded
        if moved is not None:
            subs[dest] = moved
    return {name: (frame, callees) for name, (frame, callees) in functions.items()}


# RISC-V as `llvm-objdump -d --no-show-raw-insn` prints it, compressed
# instructions uncompressed: `4203e98e:      \taddi\tsp, sp, -0x40`.
RV_INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+([a-z][\w.]*)\s*(.*)$")
# The jumps that leave a function: `jalr 0x456(ra) <sym>` after an `auipc ra`
# (the usual call), `jal <sym>`, and the tail forms `jr Y(t1) <sym>` and
# `j <sym>`. A `j` to `<sym+0x..>` is a jump within a function, dropped below.
RV_JUMPS = {"jal", "jalr", "j", "jr", "call", "tail"}
# Instructions whose first operand is read, not written: stores, branches,
# jumps, and the forms with no destination. Anything else naming a register
# first is taken to overwrite it.
RV_NO_DEST_RE = re.compile(
    r"^(?:sb|sh|sw|fsw|fsd|b[a-z]*|j|jr|ret|fence(?:\.i)?|ecall|ebreak|nop|wfi|"
    r"mret|unimp)$"
)


def signed32(value):
    """`value` as the two's-complement 32-bit integer RV32 holds it as."""
    value &= 0xFFFF_FFFF
    return value - (1 << 32) if value & 0x8000_0000 else value


def parse_riscv(disassembly):
    """Every function in a RISC-V listing as `{symbol: (frame bytes, callees)}`.

    **The frame** is every `addi sp, sp, -N`, plus every `sub sp, sp, rX` (or
    `add sp, sp, rX` with a negative `rX`) where `rX` holds a constant this
    function built with `lui`/`li`/`addi`: the form a prologue takes past the
    12-bit immediate's +/-2 KiB, which `handle_router` is. A positive `addi`
    or the matching `add` gives the frame back and is not counted, nor is `sp`
    set from another register (`addi sp, s0, -N` from the frame pointer, or
    the startup code's `auipc sp`), which reserves nothing.

    **The callees** are the targets objdump names on `jalr`/`jal`/`jr`/`j`.
    `auipc ra` + `jalr <off>(ra)` is resolved by objdump itself, so unlike on
    Xtensa there is no register to follow; a bare `jalr a0` is a function
    pointer and is not followed, as on the other parsers.
    """
    functions, symbol, regs = {}, None, {}
    for line in disassembly.splitlines():
        if sym := SYMBOL_RE.match(line):
            symbol = sym.group(1)
            functions[symbol] = [0, set()]
            regs = {}
            continue
        if symbol is None or not (insn := RV_INSN_RE.match(line)):
            continue
        mnemonic, operands = insn.group(1), insn.group(2).strip()
        ops = [op.strip() for op in operands.split(",")]
        entry = functions[symbol]

        if mnemonic == "addi" and ops[:2] == ["sp", "sp"]:
            entry[0] += max(0, -int(ops[2], 0))
            continue
        if mnemonic in ("sub", "add") and ops[:2] == ["sp", "sp"] and ops[2] in regs:
            amount = regs[ops[2]] if mnemonic == "sub" else -regs[ops[2]]
            entry[0] += max(0, amount)
            continue
        if mnemonic in RV_JUMPS and (hit := XT_TARGET_RE.search(operands)):
            target = hit.group(1)
            if target != symbol and not OFFSET_RE.search(target):
                entry[1].add(target)

        if RV_NO_DEST_RE.match(mnemonic) or not ops[0].isidentifier():
            continue
        dest = ops[0]
        if mnemonic == "lui":
            regs[dest] = signed32(int(ops[1], 0) << 12)
        elif mnemonic == "li":
            regs[dest] = signed32(int(ops[1], 0))
        elif mnemonic == "addi" and ops[1] == dest and dest in regs:
            regs[dest] = signed32(regs[dest] + int(ops[2], 0))
        else:
            regs.pop(dest, None)
    return {name: (frame, callees) for name, (frame, callees) in functions.items()}


def deepest_chain(functions, root):
    """The deepest direct-call path from `root`, as `(bytes, [(symbol, frame)])`.

    A lower bound on what that path needs, not a proof: calls through a
    register (`dyn`, wakers, `core::fmt`) are not followed, recursion is counted
    once round, and interrupt frames land on top of whatever this says.
    """
    memo, active = {}, set()

    def walk(name):
        if name in memo:
            return memo[name]
        if name in active or name not in functions:
            return 0, []
        active.add(name)
        frame, callees = functions[name]
        depth, path = max(
            (walk(callee) for callee in sorted(callees)),
            key=lambda found: found[0],
            default=(0, []),
        )
        active.discard(name)
        memo[name] = (frame + depth, [(name, frame), *path])
        return memo[name]

    return walk(root)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("elf")
    ap.add_argument(
        "--memory-x",
        help="the board's linker memory map; required for every part but the ESPs",
    )
    ap.add_argument("--objdump", help="defaults to the toolchain's llvm-objdump")
    ap.add_argument("--nm", help="defaults to the toolchain's llvm-nm")
    ap.add_argument(
        "--task-poll-pct",
        type=float,
        default=8.0,
        help="share of the stack one task's poll frame may reserve (percent)",
    )
    ap.add_argument(
        "--chain-pct",
        type=float,
        default=60.0,
        help="share of the stack the direct-call chain under a task poll may use (percent)",
    )
    ap.add_argument(
        "--chip",
        required=True,
        choices=sorted(CHIPS),
        help="the part this image is for; memory.x is checked against its real memory",
    )
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args()
    # cargo-binutils shims resolve a relative path against the workspace root,
    # not the caller's cwd.
    args.elf = os.path.abspath(args.elf)
    arch = arch_of(args.chip)
    objdump = args.objdump or find_tool("objdump", arch, args.chip)
    nm = args.nm or find_tool("nm", arch, args.chip)

    # Before anything is measured: every number below is a share of the region
    # memory.x declares, so a memory.x that does not describe this part makes
    # them all wrong while still printing OK.
    chip = CHIPS[args.chip]
    errors = []
    if is_espressif(arch):
        # No memory.x: the linked image's own stack bounds, checked against
        # the die below like any other stack top.
        wanted = {"_stack_start_cpu0", "_stack_end_cpu0"}
        top, region, layout = esp32_stack_region(symbols(nm, args.elf, wanted))
    else:
        if not args.memory_x:
            ap.error(f"--memory-x is required for --chip {args.chip}")
        with open(args.memory_x) as f:
            regions = memory_regions(f.read())
        for name, chip_region in chip.items():
            if name not in regions:
                errors.append(f"{args.memory_x}: no {name} region")
            else:
                errors += region_errors(name, regions[name], chip_region)
        top, region, layout = stack_region(nm, args.elf, args.memory_x)
    errors += stack_top_errors(top, chip["RAM"])
    if errors:
        print("FAIL: memory.x does not describe this chip:")
        for error in errors:
            print(f"  {error}")
        return 1

    budget = int(region * args.task_poll_pct / 100)
    listing = run_tool(objdump, "-d", "--no-show-raw-insn", args.elf)
    ranked = parse_frames(listing, arch)
    task_polls = [(sym, n) for sym, n in ranked if TASK_POLL_RE.search(sym)]

    print(f"{os.path.basename(args.elf)}")
    print(f"  stack region     {region} bytes, top 0x{top:08x} ({layout})")
    print(
        f"  task-poll budget {budget} bytes per task ({args.task_poll_pct:g}% of region)\n"
    )
    print("  largest frames overall (informational):")
    for symbol, size in ranked[: args.top]:
        print(f"    {size:>7}  {symbol[:88]}")

    if not task_polls:
        sys.exit("\nno TaskStorage::poll symbols found; is this an embassy image?")

    print(f"\n  task polls ({len(task_polls)}):")
    over = []
    for symbol, size in task_polls:
        bad = size > budget
        over.append((symbol, size)) if bad else None
        print(f"    {size:>7}  {symbol[:88]}{'   <-- OVER BUDGET' if bad else ''}")

    if over:
        print(
            f"\nFAIL: {len(over)} task poll frame(s) over budget. A task's poll frame is "
            f"held for the task's whole life, so this is stack no other frame can use.\n"
            f"The usual cause is a `#[task]` that `.await`s another `async fn`: its "
            f"future is built in a stack temporary and copied in."
        )
        return 1
    print(f"\nOK: largest task poll frame {task_polls[0][1]} bytes.")

    functions = parse_calls(listing, arch)
    depth, path = max(
        (deepest_chain(functions, symbol) for symbol, _ in task_polls),
        key=lambda found: found[0],
    )
    print(
        f"\n  deepest direct-call chain under a task poll: {depth} bytes "
        f"({100 * depth / region:.0f}% of region)"
    )
    for symbol, size in path:
        if size >= 256:
            print(f"    {size:>7}  {symbol[:88]}")
    if depth > region * args.chain_pct / 100:
        print(
            f"\nFAIL: that chain is over {args.chain_pct:g}% of the stack. It is a lower "
            f"bound: calls through a register and interrupt frames come on top."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
