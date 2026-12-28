"""The footprint measurement behind `just footprint` and CI's budget gate.

A size gate is only as good as what it counts. A section it misclassifies
moves a number without the image changing (or hides a change that did
happen), so each case here is a section or symbol shape a real board image
has. The ELFs are built by hand, byte for byte, so the tests need no
toolchain.
"""

import importlib.util
import struct
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "footprint", Path(__file__).resolve().parent.parent / "footprint.py"
)
footprint = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(footprint)

# --- a minimal ELF32 little-endian writer ----------------------------------

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
STT_OBJECT, STT_FUNC = 1, 2

TEXT = ("text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR)
RODATA = ("rodata", SHT_PROGBITS, SHF_ALLOC)
DATA = ("data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE)
BSS = ("bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE)


def make_elf(sections, symbols=()):
    """An ELF32 image with `sections` [(name, kind, size)] and `symbols`
    [(name, size, type, section name)]. `kind` is one of the tuples above or
    (`_`, sh_type, sh_flags). `size` may be the section's bytes instead, for a
    test that cares what is in it; otherwise it is zeros."""
    names = [""] + [s[0] for s in sections] + [".symtab", ".strtab", ".shstrtab"]
    shstrtab = b"\0"
    name_off = {}
    for name in names[1:]:
        name_off[name] = len(shstrtab)
        shstrtab += name.encode() + b"\0"

    strtab = b"\0"
    symtab = b"\0" * 16
    index = {s[0]: i + 1 for i, s in enumerate(sections)}
    for name, size, kind, section in symbols:
        off = len(strtab)
        strtab += name.encode() + b"\0"
        symtab += struct.pack("<IIIBBH", off, 0, size, kind, 0, index[section])

    body = b""
    headers = [b"\0" * 40]
    data_start = 52
    for name, (_, sh_type, flags), size in sections:
        off = data_start + len(body)
        content = size if isinstance(size, bytes) else b"\0" * size
        size = len(content)
        if sh_type != SHT_NOBITS:
            body += content
        headers.append(
            struct.pack(
                "<IIIIIIIIII", name_off[name], sh_type, flags, 0, off, size, 0, 0, 1, 0
            )
        )
    n = len(sections)
    for name, sh_type, payload, link, entsize in (
        (".symtab", SHT_SYMTAB, symtab, n + 2, 16),
        (".strtab", SHT_STRTAB, strtab, 0, 0),
        (".shstrtab", SHT_STRTAB, shstrtab, 0, 0),
    ):
        off = data_start + len(body)
        body += payload
        headers.append(
            struct.pack(
                "<IIIIIIIIII",
                name_off[name],
                sh_type,
                0,
                0,
                off,
                len(payload),
                link,
                0,
                1,
                entsize,
            )
        )
    shoff = data_start + len(body)
    ident = b"\x7fELF" + bytes([1, 1, 1]) + b"\0" * 9
    header = ident + struct.pack(
        "<HHIIIIIHHHHHH", 2, 40, 1, 0, 0, shoff, 0, 52, 0, 0, 40, len(headers), n + 3
    )
    return header + body + b"".join(headers)


def cortex_m_image(**extra):
    sections = [
        (".vector_table", RODATA, 0x400),
        (".text", TEXT, 0x10000),
        (".rodata", RODATA, 0x2000),
        (".data", DATA, 0x100),
        (".bss", BSS, 0x8000),
        (".uninit", BSS, 0x40),
        (".comment", ("_", SHT_PROGBITS, 0), 0x80),
    ]
    sections += extra.get("more", [])
    return make_elf(sections, extra.get("symbols", ()))


# --- what counts as flash and what as statics -------------------------------


def test_flash_is_every_allocated_section_with_bytes_in_the_image():
    """`.data` counts: its initial values are stored in flash and copied out."""
    m = footprint.measure(cortex_m_image())
    assert m["flash"] == 0x400 + 0x10000 + 0x2000 + 0x100


def test_statics_are_the_writable_allocated_sections():
    """`.uninit` is RAM a static owns even though nothing initialises it."""
    m = footprint.measure(cortex_m_image())
    assert m["statics"] == 0x100 + 0x8000 + 0x40


def test_non_allocated_sections_count_for_nothing():
    m = footprint.measure(cortex_m_image())
    assert ".comment" not in m["sections"]


def test_stack_reservation_is_not_statics():
    """esp-hal's `.stack` is the linker handing the stack whatever RAM is
    left: it grows when statics shrink, so counting it would make every
    saving look like no change."""
    stack = (".stack", ("_", SHT_NOBITS, SHF_ALLOC | SHF_WRITE), 0x50000)
    m = footprint.measure(cortex_m_image(more=[stack]))
    assert m["statics"] == 0x100 + 0x8000 + 0x40
    assert m["stack_reserved"] == 0x50000


def test_padding_gap_is_neither_flash_nor_statics():
    """esp-hal's `.text_gap` is NOBITS alignment between rodata and text."""
    gap = (".text_gap", ("_", SHT_NOBITS, SHF_ALLOC), 0x30FC)
    base = footprint.measure(cortex_m_image())
    m = footprint.measure(cortex_m_image(more=[gap]))
    assert (m["flash"], m["statics"]) == (base["flash"], base["statics"])


def test_code_copied_into_ram_counts_as_flash():
    """The ESP32-C6's `.rwtext` runs from RAM but is loaded from flash."""
    rwtext = (".rwtext", ("_", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR), 0xFC4)
    m = footprint.measure(cortex_m_image(more=[rwtext]))
    assert m["flash"] == 0x400 + 0x10000 + 0x2000 + 0x100 + 0xFC4
    assert m["sections"][".rwtext"] == 0xFC4


def test_empty_sections_are_left_out():
    empty = (".rodata.wifi", RODATA, 0)
    assert (
        ".rodata.wifi"
        not in footprint.measure(cortex_m_image(more=[empty]))["sections"]
    )


def test_not_an_elf_is_refused():
    with pytest.raises(ValueError):
        footprint.measure(b"MZ\x90\x00" + b"\0" * 60)


# --- symbols ------------------------------------------------------------------


NRF_HEAP_MEM = "_ZN13wayfinder_nrf4init8HEAP_MEM17h0123456789abcdefE"
ESP_HEAP = (
    "_ZN17wayfinder_esp32c66__main21____embassy_main_task36____embassy_main_task"
    "_inner_function28_$u7b$$u7b$closure$u7d$$u7d$4HEAP17h225289ac6e068c13E"
)

# The same static as the Xtensa fork's compiler names it, in v0 mangling.
XTENSA_HEAP = (
    "_RNvNCNvNvNtCsgoiqEngFrM1_15wayfinder_esp326___main21_____embassy_main_task"
    "36_____embassy_main_task_inner_function04HEAP"
)


def test_largest_symbols_first_demangled():
    m = footprint.measure(
        cortex_m_image(
            symbols=[
                ("_ZN5small1f17h0000000000000000E", 0x10, STT_FUNC, ".text"),
                ("_ZN3big4ring4RING17h0000000000000000E", 0x4000, STT_OBJECT, ".bss"),
            ]
        )
    )
    assert m["symbols"][0] == {
        "name": "big::ring::RING",
        "size": 0x4000,
        "kind": "object",
    }
    assert m["symbols"][1]["name"] == "small::f"


def test_symbol_list_is_bounded():
    syms = [(f"s{i}", i + 1, STT_FUNC, ".text") for i in range(100)]
    m = footprint.measure(cortex_m_image(symbols=syms))
    assert len(m["symbols"]) == footprint.TOP_SYMBOLS
    assert m["symbols"][0]["size"] == 100


def test_heap_is_the_heap_array_not_the_allocator_struct():
    """On the nRF boards `HEAP` is the 12-byte allocator and `HEAP_MEM` the
    32 KiB it hands out; on the ESP boards the array itself is `HEAP`."""
    nrf = footprint.measure(
        cortex_m_image(
            symbols=[
                ("_ZN13wayfinder_nrf4HEAP17h0123456789abcdefE", 12, STT_OBJECT, ".bss"),
                (NRF_HEAP_MEM, 0x2000, STT_OBJECT, ".bss"),
            ]
        )
    )
    esp = footprint.measure(
        cortex_m_image(symbols=[(ESP_HEAP, 0x2000, STT_OBJECT, ".bss")])
    )
    xtensa = footprint.measure(
        cortex_m_image(symbols=[(XTENSA_HEAP, 0x2000, STT_OBJECT, ".bss")])
    )
    assert nrf["heap"] == esp["heap"] == xtensa["heap"] == 0x2000


def test_no_heap_is_zero():
    """An image that links no allocator."""
    assert footprint.measure(cortex_m_image())["heap"] == 0


@pytest.mark.parametrize(
    ("mangled", "plain"),
    [
        ("_ZN4core9panicking5panic17h0123456789abcdefE", "core::panicking::panic"),
        (
            (
                "_ZN71_$LT$esp_alloc..EspHeap$u20$as$u20$core..alloc..global..GlobalAlloc$GT$"
                "5alloc17h930e64f18d072fe2E"
            ),
            "<esp_alloc::EspHeap as core::alloc::global::GlobalAlloc>::alloc",
        ),
        ("memcpy", "memcpy"),
        # v0, which the Xtensa fork's compiler emits.
        ("_RNvCs1234_5crate4main", "crate::main"),
        (
            "_RNvNtCsk0JUlf7dq6G_13wayfinder_log4ring4RING",
            "wayfinder_log::ring::RING",
        ),
        # An identifier beginning with `_` carries a `_` separator after its length.
        ("_RNvNtCs1_5crate6___main4POOL", "crate::__main::POOL"),
        ("_RINvCs1_5crate4funcmE", "crate::func::<u32>"),
        # An inherent impl, and a trait's, with the crate that instantiated it.
        (
            "_RNvMsh_CsiRGJFEj8ZWC_6blake2NtB5_14Blake2sVarCore8compress",
            "<blake2::Blake2sVarCore>::compress",
        ),
        (
            (
                "_RNvXs_NtCs30NxDLX8QH2_6batman6engineINtB6_12BatmanEngineKj10_Kj1_Kj8_Kj4_E"
                "NtNtCs1KaUF06ngZx_10interfaces6engine17MeshRoutingEngine9handle_rx"
                "CsbZdQSquIxxC_16wayfinder_wl55jc"
            ),
            (
                "<batman::BatmanEngine<16, 1, 8, 4> as "
                "interfaces::engine::MeshRoutingEngine>::handle_rx"
            ),
        ),
        (
            (
                "_RNvXs4_NtNtNtNtCs9XzgDsFAHmY_16curve25519_dalek7backend6serial3u325field"
                "RNtB5_16FieldElement2625NtNtNtCsihm3CQyrWqE_4core3ops5arith3Mul3mul"
            ),
            (
                "<&curve25519_dalek::backend::serial::u32::field::FieldElement2625 as "
                "core::ops::arith::Mul>::mul"
            ),
        ),
        # A digit after a length is part of the name: `Scalar29::mul`, not a
        # name 293 bytes long.
        (
            (
                "_RNvMs1_NtNtNtNtCs9XzgDsFAHmY_16curve25519_dalek7backend6serial3u326scalar"
                "NtB5_8Scalar293mul"
            ),
            "<curve25519_dalek::backend::serial::u32::scalar::Scalar29>::mul",
        ),
        # Every kind of type, constant and special name.
        (
            "_RINvCs1_1c1fAhj10_ShTmyERNtB2_1SQePaOxE",
            (
                "c::f::<[u8; 16], [u8], (u32, u64), &c::S, &mut str, *const i8, *mut i64>"
            ),
        ),
        ("_RINvCs1_1c1fTmEuE", "c::f::<(u32,), ()>"),
        ("_RINvCs1_1c1fKb1_Kln5_Kc61_KpE", "c::f::<true, -5, 'a', _>"),
        (
            "_RINvCs1_1c1fFUKCmEuFhEzE",
            ('c::f::<unsafe extern "C" fn(u32), fn(u8) -> !>'),
        ),
        ("_RINvCs1_1c1fDNtB2_1TNtB2_1UEL_E", "c::f::<dyn c::T + c::U>"),
        ("_RINvCs1_1c1fDINtB2_1ThEp4ItemmEL_E", "c::f::<dyn c::T<u8, Item = u32>>"),
        ("_RINvCs1_1c1fL_NtB2_1SE", "c::f::<'_, c::S>"),
        ("_RNSNvYNtCs1_1c1SNtB6_1T1f6vtable", "<c::S as c::T>::f::{shim:vtable}"),
        # A tuple struct's constructor, used as a function: `.map(Id)`.
        ("_RNcNtCs1_1c2Id0", "c::Id"),
        (
            (
                "_RINvMNtCs9ICdgtll4YR_4core6optionINtB3_6OptionNtNtNtCsiXin0jK7iad_"
                "14regex_automata4util10primitives10SmallIndexE3mapNtBK_7StateIDNcB1Q_0EBO_"
            ),
            (
                "<core::option::Option<regex_automata::util::primitives::SmallIndex>>::map"
                "::<regex_automata::util::primitives::StateID, "
                "regex_automata::util::primitives::StateID>"
            ),
        ),
        # What LLVM appends when it clones or splits a function.
        ("_RNvCs1_5crate4main.llvm.123", "crate::main"),
        # Not a whole name: left mangled rather than misread.
        ("_RINvCs1_5crate4funcm", "_RINvCs1_5crate4funcm"),
        ("_RNvCs1_5crate4main!", "_RNvCs1_5crate4main!"),
        # A back-reference to itself.
        ("_RNvB1_4main", "_RNvB1_4main"),
    ],
)
def test_demangle(mangled, plain):
    assert footprint.demangle(mangled) == plain


def test_a_symbol_keeps_its_name_when_its_crates_hash_changes():
    """A compiler or dependency bump changes every crate's disambiguator. The
    diff must show that a function grew, not one gone and another new."""
    name = "_RNvMNtCs{}_6batman6engineINtB4_12BatmanEngineKj10_E11purge_stale"
    before, after = (
        report(
            dk=footprint.measure(
                cortex_m_image(symbols=[(name.format(h), size, STT_FUNC, ".text")])
            )
        )
        for h, size in (("30NxDLX8QH2", 0x100), ("b0fM7yNuBDC", 0x120))
    )
    assert footprint.diff(before, after)["dk"]["symbols"] == [
        ("<batman::BatmanEngine<16>>::purge_stale", 0x100, 0x120)
    ]


# --- comparing two runs -------------------------------------------------------


def report(**boards):
    return {"schema": footprint.SCHEMA, "commit": "x", "boards": boards}


def board(flash, statics, heap=0, symbols=()):
    return {
        "flash": flash,
        "statics": statics,
        "heap": heap,
        "stack_reserved": 0,
        "sections": {},
        "symbols": [{"name": n, "size": s, "kind": "func"} for n, s in symbols],
    }


def test_diff_reports_each_boards_delta():
    rows = footprint.diff(
        report(dk=board(1000, 500), wl55=board(200, 100)),
        report(dk=board(1100, 480), wl55=board(200, 100)),
    )
    assert rows["dk"]["flash"] == (1000, 1100)
    assert rows["dk"]["statics"] == (500, 480)
    assert rows["wl55"]["flash"] == (200, 200)


def test_diff_names_a_board_on_only_one_side():
    rows = footprint.diff(report(dk=board(1, 1)), report(c6=board(2, 2)))
    assert rows["dk"]["flash"] == (1, None)
    assert rows["c6"]["flash"] == (None, 2)


def test_diff_lists_the_symbols_that_moved():
    rows = footprint.diff(
        report(dk=board(1, 1, symbols=[("a", 100), ("b", 50), ("gone", 9)])),
        report(dk=board(1, 1, symbols=[("a", 140), ("b", 50), ("new", 30)])),
    )
    assert rows["dk"]["symbols"] == [
        ("a", 100, 140),
        ("new", None, 30),
        ("gone", 9, None),
    ]


def test_markdown_shows_signed_change():
    text = footprint.render_diff(
        footprint.diff(report(dk=board(1000, 500)), report(dk=board(1100, 480)))
    )
    assert "| dk | flash | 1,000 | 1,100 | +100 |" in text
    assert "| dk | statics | 500 | 480 | -20 |" in text


def test_markdown_says_when_nothing_moved():
    same = report(dk=board(1, 1))
    assert "No change" in footprint.render_diff(footprint.diff(same, same))


# --- budgets --------------------------------------------------------------------


def test_within_budget_passes():
    assert (
        footprint.check(
            report(dk=board(100, 50)), {"dk": {"flash": 100, "statics": 60}}
        )
        == []
    )


def test_over_budget_names_board_and_overshoot():
    problems = footprint.check(
        report(dk=board(101, 50)), {"dk": {"flash": 100, "statics": 60}}
    )
    assert problems == ["dk: flash 101 B is 1 B over its 100 B budget"]


def test_measured_board_without_a_budget_fails():
    """A new board must be given a budget, or it is never gated at all."""
    problems = footprint.check(report(c6=board(1, 1)), {})
    assert problems == ["c6: measured but has no budget in footprint-budget.toml"]


def test_budget_for_unmeasured_board_fails():
    """A budget whose board CI stopped measuring is a gate that silently
    stopped running."""
    problems = footprint.check(report(), {"dk": {"flash": 1, "statics": 1}})
    assert problems == ["dk: has a budget but was not measured"]


def test_budget_may_omit_a_dimension():
    assert footprint.check(report(dk=board(10**9, 1)), {"dk": {"statics": 1}}) == []


# --- finding the baseline a PR is compared against ----------------------------


def artifact(sha, branch="main", expired=False, id=1, fork=False, run=None):
    return {
        "id": id,
        "expired": expired,
        "workflow_run": {
            "id": run if run is not None else 100 + id,
            "head_sha": sha,
            "head_branch": branch,
            "repository_id": 1,
            "head_repository_id": 2 if fork else 1,
        },
    }


def test_baseline_prefers_the_merge_commits_parent():
    """A PR's run builds the PR merged onto main's tip, so main's run of that
    tip is the exact before."""
    arts = [artifact("newer", id=1), artifact("tip", id=2), artifact("older", id=3)]
    assert footprint.pick_baseline(arts, "tip")["id"] == 2


def test_baseline_falls_back_to_newest_main():
    arts = [
        artifact("pr", branch="feature", id=1),
        artifact("a", id=2),
        artifact("b", id=3),
    ]
    chosen = footprint.pick_baseline(arts, "missing")
    assert chosen["id"] == 2


def test_baseline_skips_expired():
    arts = [artifact("tip", expired=True, id=1), artifact("a", id=2)]
    assert footprint.pick_baseline(arts, "tip")["id"] == 2


def test_no_baseline():
    assert footprint.pick_baseline([artifact("a", branch="x")], "a") is None


def test_misspelt_budget_key_fails():
    """A typo would otherwise be a budget that holds nothing."""
    problems = footprint.check(report(dk=board(1, 1)), {"dk": {"flsh": 1}})
    assert problems == ["dk: unknown budget key 'flsh'"]


def test_baseline_ignores_a_forks_main():
    """A PR from a fork's own `main` runs with `head_branch: main` too."""
    arts = [artifact("tip", fork=True, id=1), artifact("a", id=2)]
    assert footprint.pick_baseline(arts, "tip")["id"] == 2


def test_baseline_never_picks_the_current_runs_own_artifact():
    """The `footprint` job runs after its own run uploaded, so on `main` the
    newest artifact is the one it is about to compare against itself."""
    arts = [artifact("this", run=7, id=1), artifact("older", id=2)]
    assert footprint.pick_baseline(arts, "missing", exclude_run=7)["id"] == 2


# --- the checkout path in an image ------------------------------------------


def image_naming(path, kind=RODATA):
    return make_elf([(".text", TEXT, 0x100), (".rodata", kind, path + b"/src/a.rs:1")])


def test_checkout_paths_in_flash_are_counted():
    """Every one costs flash, and makes the size depend on where the tree is."""
    image = make_elf(
        [(".rodata", RODATA, b"event /w/tree/a.rs:1event /w/tree/b.rs:2./c.rs")]
    )
    assert footprint.count_paths(image, "/w/tree") == 2


def test_a_remapped_image_has_no_checkout_paths():
    assert footprint.count_paths(image_naming(b"."), "/w/tree") == 0


def test_a_longer_directory_name_is_not_the_checkout():
    assert footprint.count_paths(image_naming(b"/w/tree-2"), "/w/tree") == 0


def test_paths_outside_flash_do_not_count():
    """Debug info names the sources too, but it is never flashed."""
    debug = image_naming(b"/w/tree", kind=("_", SHT_PROGBITS, 0))
    assert footprint.count_paths(debug, "/w/tree") == 0


def test_measuring_an_image_that_names_the_checkout_fails(tmp_path, capsys):
    """Its flash number would be this directory's, not this commit's."""
    elf, out = tmp_path / "image", tmp_path / "out.json"
    elf.write_bytes(image_naming(str(footprint.REPO_ROOT).encode()))
    assert footprint.main(["measure", str(elf), "--board", "b", "--out", str(out)]) == 1
    assert "--remap-path-prefix" in capsys.readouterr().out
    assert not out.exists()


def test_measuring_a_remapped_image_writes_its_footprint(tmp_path):
    elf, out = tmp_path / "image", tmp_path / "out.json"
    elf.write_bytes(image_naming(b"."))
    assert footprint.main(["measure", str(elf), "--board", "b", "--out", str(out)]) == 0
    assert out.exists()
