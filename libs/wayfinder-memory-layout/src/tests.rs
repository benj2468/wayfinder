use super::*;

const DK_MEMORY_X: &str = include_str!("../../../bins/wayfinder-nrf52840/memory.x");
const DONGLE_MEMORY_X: &str = include_str!("../../../bins/wayfinder-nrf52840-dongle/memory.x");
const F411_MEMORY_X: &str = include_str!("../../../bins/wayfinder-stm32f411/memory.x");
const WL55_MEMORY_X: &str = include_str!("../../../bins/wayfinder-wl55jc/memory.x");

fn region(origin: u64, length: u64) -> Region {
    Region { origin, length }
}

fn parse(src: &str) -> MemoryMap {
    MemoryMap::parse(src).expect("parses")
}

/// A one-region-per-line `MEMORY` block.
fn memory(entries: &[&str]) -> String {
    format!("MEMORY\n{{\n  {}\n}}\n", entries.join("\n  "))
}

/// `src` with the line declaring `name` replaced by `entry`.
fn replace_region(src: &str, name: &str, entry: &str) -> String {
    let prefix = format!("{name} :");
    let mut hit = false;
    let out = src
        .lines()
        .map(|line| {
            if line.trim_start().starts_with(&prefix) {
                hit = true;
                format!("  {entry}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(hit, "no {name} line to replace");
    out
}

// --- parsing -------------------------------------------------------------

#[test]
fn parses_hex_decimal_and_suffixed_literals() {
    let map = parse(&memory(&[
        "FLASH : ORIGIN = 0x08000000, LENGTH = 252K",
        "RAM : ORIGIN = 536870912, LENGTH = 1M",
    ]));
    assert_eq!(map.get(FLASH), Some(region(0x0800_0000, 252 * 1024)));
    assert_eq!(map.get(RAM), Some(region(0x2000_0000, 1024 * 1024)));
    assert_eq!(map.get(DURABLE_STORE), None);
}

#[test]
fn parses_sums_and_differences() {
    let map = parse(&memory(&[
        "RAM : ORIGIN = 0x20000000 + 8, LENGTH = 256K - 8",
    ]));
    assert_eq!(map.get(RAM), Some(region(0x2000_0008, 256 * 1024 - 8)));
}

#[test]
fn skips_comments_inside_and_outside_the_block() {
    let src = "/* header */\nMEMORY\n{\n  /* a\n   * long one */\n  FLASH : ORIGIN = 0, LENGTH = 4K /* trailing */\n}\n/* footer */\n";
    assert_eq!(parse(src).get(FLASH), Some(region(0, 4096)));
}

#[test]
fn keeps_file_order() {
    let map = parse(&memory(&[
        "RAM : ORIGIN = 0, LENGTH = 1",
        "FLASH : ORIGIN = 0, LENGTH = 1",
    ]));
    let names: Vec<_> = map.regions().map(|(n, _)| n).collect();
    assert_eq!(names, [RAM, FLASH]);
}

#[test]
fn every_board_memory_x_parses() {
    for src in [DK_MEMORY_X, DONGLE_MEMORY_X, F411_MEMORY_X, WL55_MEMORY_X] {
        let map = parse(src);
        assert!(map.get(FLASH).is_some() && map.get(RAM).is_some());
    }
    assert_eq!(
        parse(DONGLE_MEMORY_X).get(RAM),
        Some(region(0x2000_0008, 256 * 1024 - 8))
    );
}

fn rejects(src: &str) {
    assert!(MemoryMap::parse(src).is_err(), "accepted {src:?}");
}

#[test]
fn rejects_an_expression_it_cannot_read() {
    // Every one of these is valid GNU ld; none is a form the boards use, so
    // the parser refuses rather than guessing.
    for entry in [
        "FLASH : ORIGIN = 0, LENGTH = 2 * 4K",
        "FLASH : ORIGIN = 0, LENGTH = (4K)",
        "FLASH : ORIGIN = ORIGIN(RAM), LENGTH = 4K",
        "FLASH : ORIGIN = 0, LENGTH = 4k",
        "FLASH : ORIGIN = 0, LENGTH = 4G",
        "FLASH : ORIGIN = 0, LENGTH = 0x",
        "FLASH : ORIGIN = 0, LENGTH = -4",
        "FLASH : ORIGIN = 0, LENGTH = 4 - 8",
        "FLASH : ORIGIN = 0, LENGTH = 0xffffffffffffffff + 1",
        "FLASH : ORIGIN = 0, LENGTH =",
        "FLASH (rx) : ORIGIN = 0, LENGTH = 4K",
        "FLASH : org = 0, len = 4K",
        "FLASH : ORIGIN = 0 LENGTH = 4K",
        "FLASH : LENGTH = 4K, ORIGIN = 0",
        "FLASH : ORIGIN = 0, LENGTH = 4K;",
    ] {
        rejects(&memory(&[entry]));
    }
}

#[test]
fn rejects_anything_outside_the_memory_block() {
    rejects("");
    rejects("/* only a comment */");
    rejects(&format!(
        "{}SECTIONS {{ }}\n",
        memory(&["FLASH : ORIGIN = 0, LENGTH = 4K"])
    ));
    rejects(&format!(
        "INCLUDE other.x\n{}",
        memory(&["FLASH : ORIGIN = 0, LENGTH = 4K"])
    ));
    rejects(&format!(
        "{}{}",
        memory(&["FLASH : ORIGIN = 0, LENGTH = 4K"]),
        memory(&["RAM : ORIGIN = 0, LENGTH = 4K"])
    ));
}

#[test]
fn rejects_malformed_structure() {
    rejects("MEMORY\n{\n  FLASH : ORIGIN = 0, LENGTH = 4K\n");
    rejects("MEMORY FLASH : ORIGIN = 0, LENGTH = 4K }");
    rejects("/* unterminated\nMEMORY { FLASH : ORIGIN = 0, LENGTH = 4K }");
    rejects(&memory(&[
        "FLASH : ORIGIN = 0, LENGTH = 4K",
        "FLASH : ORIGIN = 0x1000, LENGTH = 4K",
    ]));
}

// --- checking ------------------------------------------------------------

#[test]
fn every_board_passes_and_its_store_offset_is_the_one_it_used_to_hard_code() {
    // The values the boards' hand-written `DURABLE_STORE_BASE`s held before
    // `build.rs` derived them, so moving the statement moved no store.
    assert_eq!(
        check(&parse(DK_MEMORY_X), &NRF52840_DK),
        Ok(vec![(DURABLE_STORE, 1024 * 1024 - 2 * 4096)])
    );
    assert_eq!(
        check(&parse(DONGLE_MEMORY_X), &NRF52840_DONGLE),
        Ok(vec![(DURABLE_STORE, 0xE_0000 - 2 * 4096)])
    );
    assert_eq!(check(&parse(F411_MEMORY_X), &STM32F411RE), Ok(vec![]));
    assert_eq!(
        check(&parse(WL55_MEMORY_X), &STM32WL55JC),
        Ok(vec![(DURABLE_STORE, 256 * 1024 - 2 * 2048)])
    );
}

#[test]
fn rejects_a_dk_image_grown_over_its_store() {
    let src = with(
        DK_SINGLE,
        FLASH,
        Some("FLASH : ORIGIN = 0x00000000, LENGTH = 1020K"),
    );
    assert_eq!(
        check(&parse(&src), &NRF52840_DK),
        Err(LayoutError::Overlap {
            a: FLASH.into(),
            a_region: region(0, 1020 * 1024),
            b: DURABLE_STORE.into(),
            b_region: region(0xF_E000, 8 * 1024),
        })
    );
}

#[test]
fn rejects_a_wl55_store_past_the_end_of_the_part() {
    let src = replace_region(
        WL55_MEMORY_X,
        DURABLE_STORE,
        "DURABLE_STORE : ORIGIN = 0x08040000, LENGTH = 4K",
    );
    assert!(matches!(
        check(&parse(&src), &STM32WL55JC),
        Err(LayoutError::OutsidePart { name, .. }) if name == DURABLE_STORE
    ));
}

#[test]
fn rejects_an_image_past_the_end_of_the_part() {
    let src = replace_region(
        F411_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x08000000, LENGTH = 1M",
    );
    assert!(matches!(
        check(&parse(&src), &STM32F411RE),
        Err(LayoutError::OutsidePart { name, .. }) if name == FLASH
    ));
}

#[test]
fn rejects_an_image_below_the_part() {
    // The F411's boot alias at 0 is not programmable flash.
    let src = replace_region(
        F411_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x00000000, LENGTH = 512K",
    );
    assert!(matches!(
        check(&parse(&src), &STM32F411RE),
        Err(LayoutError::OutsidePart { .. })
    ));
}

#[test]
fn rejects_a_misaligned_store() {
    let src = replace_region(
        WL55_MEMORY_X,
        DURABLE_STORE,
        "DURABLE_STORE : ORIGIN = 0x0803F000 + 1024, LENGTH = 4K - 1024",
    );
    assert!(matches!(
        check(&parse(&src), &STM32WL55JC),
        Err(LayoutError::Misaligned { name, .. }) if name == DURABLE_STORE
    ));
}

#[test]
fn rejects_a_store_that_is_not_two_pages() {
    let src = replace_region(
        DK_MEMORY_X,
        DURABLE_STORE,
        "DURABLE_STORE : ORIGIN = 0x000FF000, LENGTH = 4K",
    );
    assert_eq!(
        check(&parse(&src), &NRF52840_DK),
        Err(LayoutError::StoreSize {
            name: DURABLE_STORE.into(),
            store: region(0xF_F000, 4096),
            expected: 8192,
        })
    );
}

#[test]
fn rejects_a_dongle_store_in_the_bootloader() {
    let src = replace_region(
        DONGLE_MEMORY_X,
        DURABLE_STORE,
        "DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K",
    );
    assert!(matches!(
        check(&parse(&src), &NRF52840_DONGLE),
        Err(LayoutError::Reserved { name, owner: "Nordic Open Bootloader", .. }) if name == DURABLE_STORE
    ));
}

#[test]
fn rejects_a_dongle_image_over_the_mbr() {
    // The DK's layout, flashed onto a dongle, would erase the MBR DFU needs.
    let src = replace_region(
        DONGLE_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x00000000, LENGTH = 888K",
    );
    assert!(matches!(
        check(&parse(&src), &NRF52840_DONGLE),
        Err(LayoutError::Reserved { name, owner: "Nordic MBR", .. }) if name == FLASH
    ));
}

#[test]
fn rejects_a_missing_or_unexpected_store() {
    let no_store = memory(&[
        "FLASH : ORIGIN = 0x00000000, LENGTH = 1016K",
        "RAM : ORIGIN = 0x20000000, LENGTH = 256K",
    ]);
    assert_eq!(
        check(&parse(&no_store), &NRF52840_DK),
        Err(LayoutError::Missing(DURABLE_STORE))
    );

    let f411_with_store = F411_MEMORY_X.replace(
        "RAM : ORIGIN",
        "DURABLE_STORE : ORIGIN = 0x08070000, LENGTH = 32K\n  RAM : ORIGIN",
    );
    assert_eq!(
        check(&parse(&f411_with_store), &STM32F411RE),
        Err(LayoutError::Unexpected(DURABLE_STORE.into()))
    );
}

#[test]
fn rejects_a_missing_image_or_ram_and_unknown_regions() {
    let part = NRF52840_DK;
    let store = "DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K";
    assert_eq!(
        check(
            &parse(&memory(&[
                "RAM : ORIGIN = 0x20000000, LENGTH = 256K",
                store
            ])),
            &part
        ),
        Err(LayoutError::Missing(FLASH))
    );
    assert_eq!(
        check(
            &parse(&memory(&["FLASH : ORIGIN = 0, LENGTH = 1016K", store])),
            &part
        ),
        Err(LayoutError::Missing(RAM))
    );
    assert_eq!(
        check(
            &parse(&memory(&[
                "FLASH : ORIGIN = 0, LENGTH = 1016K",
                "RAM : ORIGIN = 0x20000000, LENGTH = 256K",
                store,
                "CCMRAM : ORIGIN = 0x10000000, LENGTH = 64K",
            ])),
            &part
        ),
        Err(LayoutError::Unexpected("CCMRAM".into()))
    );
}

#[test]
fn rejects_an_empty_image() {
    let src = replace_region(
        DK_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x00000000, LENGTH = 0",
    );
    assert_eq!(
        check(&parse(&src), &NRF52840_DK),
        Err(LayoutError::Empty(FLASH.into()))
    );
}

// --- A/B update layout (design 31 §3.6) ------------------------------------

/// The DK's layout under design 31 §3.6, numbers verbatim: a 24 KiB
/// `embassy-boot` at 0, one STATE page, ACTIVE and DFU, and the durable store
/// where it is today. (`0xFC000..0xFE000` is a gap until the DK declares
/// design 40's revocation store.)
const DK_AB: &[&str] = &[
    "BOOTLOADER : ORIGIN = 0x00000000, LENGTH = 24K",
    "BOOTLOADER_STATE : ORIGIN = 0x00006000, LENGTH = 4K",
    "FLASH : ORIGIN = 0x00007000, LENGTH = 488K",
    "DFU : ORIGIN = 0x00081000, LENGTH = 492K",
    "DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K",
    "RAM : ORIGIN = 0x20000000, LENGTH = 256K",
];

/// The DK's layout before design 31 moved it onto A/B: one image at 0, the
/// durable store in the top two pages. The fixture for a part with no
/// bootloader, where the image itself must sit at the reset vector.
const DK_SINGLE: &[&str] = &[
    "FLASH : ORIGIN = 0x00000000, LENGTH = 1016K",
    "DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K",
    "RAM : ORIGIN = 0x20000000, LENGTH = 256K",
];

/// The dongle's layout under design 31 §3.6: `embassy-boot` where the Open
/// Bootloader jumps (`0x1000`), above the MBR.
const DONGLE_AB: &[&str] = &[
    "BOOTLOADER : ORIGIN = 0x00001000, LENGTH = 24K",
    "BOOTLOADER_STATE : ORIGIN = 0x00007000, LENGTH = 4K",
    "FLASH : ORIGIN = 0x00008000, LENGTH = 420K",
    "DFU : ORIGIN = 0x00071000, LENGTH = 428K",
    "DURABLE_STORE : ORIGIN = 0x000DE000, LENGTH = 8K",
    "RAM : ORIGIN = 0x20000008, LENGTH = 256K - 8",
];

/// `entries` with the one declaring `name` replaced by `entry`, or dropped
/// when `entry` is `None`.
fn with(entries: &[&str], name: &str, entry: Option<&str>) -> String {
    let prefix = format!("{name} :");
    assert!(
        entries.iter().any(|e| e.starts_with(&prefix)),
        "no {name} entry"
    );
    let entries: Vec<&str> = entries
        .iter()
        .filter_map(|e| {
            if e.starts_with(&prefix) {
                entry
            } else {
                Some(*e)
            }
        })
        .collect();
    memory(&entries)
}

#[test]
fn the_dk_ships_design_31s_layout() {
    // The DK's `memory.x` is read by both its images (the application's
    // `build.rs` and the bootloader's), so this pins the layout both link
    // against, not only the one the application does.
    assert_eq!(parse(DK_MEMORY_X), parse(&memory(DK_AB)));
}

#[test]
fn design_31_layouts_pass_and_keep_the_store_where_it_is() {
    // §3.6: "DURABLE_STORE_BASE is unchanged on both".
    assert_eq!(
        check(&parse(&memory(DK_AB)), &NRF52840_DK),
        Ok(vec![(DURABLE_STORE, 0xF_E000)])
    );
    assert_eq!(
        check(&parse(&memory(DONGLE_AB)), &NRF52840_DONGLE),
        Ok(vec![(DURABLE_STORE, 0xD_E000)])
    );
}

#[test]
fn an_update_layout_declares_all_three_regions_or_none() {
    for name in [BOOTLOADER, BOOTLOADER_STATE, DFU] {
        assert_eq!(
            check(&parse(&with(DK_AB, name, None)), &NRF52840_DK),
            Err(LayoutError::Missing(name)),
            "without {name}"
        );
    }
}

#[test]
fn a_part_design_31_defers_has_no_update_layout() {
    // §3.6 defers both STM32s: the F411's sectors are not uniform pages, and
    // the WL55 has no room for a second slot.
    let src = F411_MEMORY_X.replace(
        "RAM : ORIGIN",
        "BOOTLOADER : ORIGIN = 0x08000000, LENGTH = 16K
  RAM : ORIGIN",
    );
    assert_eq!(
        check(&parse(&src), &STM32F411RE),
        Err(LayoutError::Unexpected(BOOTLOADER.into()))
    );
}

#[test]
fn dfu_must_be_at_least_one_page_larger_than_the_image() {
    // embassy-boot's swap needs the scratch page: `dfu - active >= page_size`.
    let equal = with(DK_AB, DFU, Some("DFU : ORIGIN = 0x00081000, LENGTH = 488K"));
    assert_eq!(
        check(&parse(&equal), &NRF52840_DK),
        Err(LayoutError::DfuTooSmall {
            active: region(0x7000, 488 * 1024),
            dfu: region(0x8_1000, 488 * 1024),
            page_size: 4096,
        })
    );
}

#[test]
fn the_state_page_must_hold_the_swap_progress() {
    // embassy-boot asserts `2 + 4 * pages <= state / write_size`. One 4 KiB
    // page holds it at the nRF's 4-byte write for any image the part can hold,
    // so a part with a wider write is what can fail it: 122 pages need
    // (2 + 488) * 64 = 31,360 bytes.
    let wide = Part {
        update_write_size: Some(64),
        ..NRF52840_DK
    };
    assert_eq!(
        check(&parse(&memory(DK_AB)), &wide),
        Err(LayoutError::StateTooSmall {
            state: region(0x6000, 4096),
            needed: 31_360,
        })
    );
}

#[test]
fn update_regions_are_whole_erase_pages() {
    for (name, entry) in [
        (DFU, "DFU : ORIGIN = 0x00081800, LENGTH = 490K"),
        (FLASH, "FLASH : ORIGIN = 0x00007000, LENGTH = 487K + 512"),
        (
            BOOTLOADER_STATE,
            "BOOTLOADER_STATE : ORIGIN = 0x00006000, LENGTH = 2K",
        ),
    ] {
        assert!(
            matches!(
                check(&parse(&with(DK_AB, name, Some(entry))), &NRF52840_DK),
                Err(LayoutError::NotWholePages { name: n, page_size: 4096, .. }) if n == name
            ),
            "{name}"
        );
    }
}

#[test]
fn update_regions_may_not_share_flash() {
    let dfu_over_store = with(DK_AB, DFU, Some("DFU : ORIGIN = 0x00084000, LENGTH = 492K"));
    assert_eq!(
        check(&parse(&dfu_over_store), &NRF52840_DK),
        Err(LayoutError::Overlap {
            a: DFU.into(),
            a_region: region(0x8_4000, 492 * 1024),
            b: DURABLE_STORE.into(),
            b_region: region(0xF_E000, 8 * 1024),
        })
    );

    let state_in_bootloader = with(
        DK_AB,
        BOOTLOADER_STATE,
        Some("BOOTLOADER_STATE : ORIGIN = 0x00005000, LENGTH = 4K"),
    );
    assert!(matches!(
        check(&parse(&state_in_bootloader), &NRF52840_DK),
        Err(LayoutError::Overlap { a, b, .. }) if a == BOOTLOADER && b == BOOTLOADER_STATE
    ));
}

#[test]
fn a_dongle_dfu_may_not_reach_the_open_bootloader() {
    // Reported as the reservation, not as the store it also runs over: each
    // region is checked against the part before regions are compared.
    let src = with(
        DONGLE_AB,
        DFU,
        Some("DFU : ORIGIN = 0x00071000, LENGTH = 520K"),
    );
    assert!(matches!(
        check(&parse(&src), &NRF52840_DONGLE),
        Err(LayoutError::Reserved { name, owner: "Nordic Open Bootloader", .. }) if name == DFU
    ));
}

#[test]
fn the_first_image_the_part_runs_starts_where_it_boots() {
    // With a bootloader, it is what must sit at the reset vector…
    let moved = with(
        DK_AB,
        BOOTLOADER,
        Some("BOOTLOADER : ORIGIN = 0x00001000, LENGTH = 20K"),
    );
    assert_eq!(
        check(&parse(&moved), &NRF52840_DK),
        Err(LayoutError::BootOrigin {
            name: BOOTLOADER,
            region: region(0x1000, 20 * 1024),
            boot_origin: 0,
        })
    );
    // …and without one, the image is. The dongle's layout on a DK leaves the
    // reset vector in erased flash.
    let src = with(
        DK_SINGLE,
        FLASH,
        Some("FLASH : ORIGIN = 0x00001000, LENGTH = 1012K"),
    );
    assert_eq!(
        check(&parse(&src), &NRF52840_DK),
        Err(LayoutError::BootOrigin {
            name: FLASH,
            region: region(0x1000, 1012 * 1024),
            boot_origin: 0,
        })
    );
}

#[test]
fn linker_symbols_name_state_and_dfu_for_embassy_boot() {
    // `FirmwareUpdaterConfig::from_linkerfile` reads these four as offsets
    // into the flash device. nRF flash starts at 0, so here they equal the
    // regions' addresses.
    let src = linker_symbols(&parse(&memory(DK_AB)), &NRF52840_DK);
    for line in [
        "__bootloader_state_start = 0x00006000;",
        "__bootloader_state_end = 0x00007000;",
        "__bootloader_dfu_start = 0x00081000;",
        "__bootloader_dfu_end = 0x000fc000;",
    ] {
        assert!(src.contains(line), "{line} missing from:\n{src}");
    }
    assert_eq!(
        linker_symbols(&parse(&memory(DK_SINGLE)), &NRF52840_DK),
        "",
        "a board with no bootloader defines none"
    );
}

#[test]
fn linker_symbols_are_offsets_from_the_parts_flash_origin() {
    // `from_linkerfile` builds `Partition::new(flash, start, end - start)`:
    // an offset into the flash device, not an address. On a part whose flash
    // starts at 0x0800_0000 an absolute address would point the updater
    // 128 MiB past the end of its flash.
    let src = linker_symbols(
        &parse(&memory(&[
            "BOOTLOADER : ORIGIN = 0x08000000, LENGTH = 24K",
            "BOOTLOADER_STATE : ORIGIN = 0x08006000, LENGTH = 4K",
            "FLASH : ORIGIN = 0x08007000, LENGTH = 100K",
            "DFU : ORIGIN = 0x08020000, LENGTH = 104K",
            "RAM : ORIGIN = 0x20000000, LENGTH = 64K",
        ])),
        &STM32WL55JC,
    );
    for line in [
        "__bootloader_state_start = 0x00006000;",
        "__bootloader_state_end = 0x00007000;",
        "__bootloader_dfu_start = 0x00020000;",
        "__bootloader_dfu_end = 0x0003a000;",
    ] {
        assert!(src.contains(line), "{line} missing from:\n{src}");
    }
}

#[test]
fn bootloader_script_links_into_its_own_region_and_names_all_three_slots() {
    let src = bootloader_script(&parse(&memory(DK_AB)), &NRF52840_DK, 16 * 1024).unwrap();
    for line in [
        "FLASH : ORIGIN = 0x00000000, LENGTH = 0x6000",
        "RAM : ORIGIN = 0x20000000, LENGTH = 0x4000",
        "__bootloader_state_start = 0x00006000;",
        "__bootloader_state_end = 0x00007000;",
        "__bootloader_active_start = 0x00007000;",
        "__bootloader_active_end = 0x00081000;",
        "__bootloader_dfu_start = 0x00081000;",
        "__bootloader_dfu_end = 0x000fc000;",
    ] {
        assert!(src.contains(line), "{line} missing from:\n{src}");
    }
    // Its MEMORY block is the bootloader's whole layout: its own FLASH and RAM
    // and nothing of the application's. (The parser reads only the block, so
    // the symbol assignments after it are cut off first.)
    let block = src.split("__bootloader").next().unwrap();
    let parsed = MemoryMap::parse(block).expect("the generated MEMORY block parses");
    assert_eq!(parsed.get(FLASH), Some(region(0, 24 * 1024)));
    assert_eq!(parsed.get(RAM), Some(region(0x2000_0000, 16 * 1024)));
    assert_eq!(parsed.regions().count(), 2, "{src}");
}

#[test]
fn bootloader_script_offsets_are_from_the_parts_flash_origin() {
    // `from_linkerfile_blocking` builds `BlockingPartition::new(flash, start,
    // len)`: offsets, not addresses. The bootloader's own FLASH region is an
    // address, because the linker places code there.
    let src = bootloader_script(
        &parse(&memory(&[
            "BOOTLOADER : ORIGIN = 0x08000000, LENGTH = 24K",
            "BOOTLOADER_STATE : ORIGIN = 0x08006000, LENGTH = 4K",
            "FLASH : ORIGIN = 0x08007000, LENGTH = 100K",
            "DFU : ORIGIN = 0x08020000, LENGTH = 104K",
            "RAM : ORIGIN = 0x20000000, LENGTH = 64K",
        ])),
        &STM32WL55JC,
        16 * 1024,
    )
    .unwrap();
    for line in [
        "FLASH : ORIGIN = 0x08000000, LENGTH = 0x6000",
        "__bootloader_state_start = 0x00006000;",
        "__bootloader_state_end = 0x00007000;",
        "__bootloader_active_start = 0x00007000;",
        "__bootloader_active_end = 0x00020000;",
        "__bootloader_dfu_start = 0x00020000;",
        "__bootloader_dfu_end = 0x0003a000;",
    ] {
        assert!(src.contains(line), "{line} missing from:\n{src}");
    }
}

#[test]
fn bootloader_script_refuses_ram_smaller_than_its_share() {
    let src = with(DK_AB, RAM, Some("RAM : ORIGIN = 0x20000000, LENGTH = 8K"));
    assert_eq!(
        bootloader_script(&parse(&src), &NRF52840_DK, 16 * 1024),
        Err(BootScriptError::RamTooSmall {
            ram: 8 * 1024,
            boot_ram: 16 * 1024
        })
    );
}

#[test]
fn bootloader_script_needs_an_a_b_layout() {
    assert_eq!(
        bootloader_script(&parse(&memory(DK_SINGLE)), &NRF52840_DK, 16 * 1024),
        Err(BootScriptError::Missing(BOOTLOADER))
    );
    for name in [BOOTLOADER_STATE, DFU, RAM] {
        assert_eq!(
            bootloader_script(&parse(&with(DK_AB, name, None)), &NRF52840_DK, 16 * 1024),
            Err(BootScriptError::Missing(name)),
            "{name}"
        );
    }
}

// --- a second store (design 40 §3.6) ---------------------------------------

/// The DK once it keeps a revocation list too.
const DK_TWO_STORES: Part = Part {
    stores: &[REVOCATION_STORE, DURABLE_STORE],
    ..NRF52840_DK
};

/// The gap design 31 leaves below the DK's identity store, filled.
const DK_REVOCATION: &str = "REVOCATION_STORE : ORIGIN = 0x000FC000, LENGTH = 8K";

/// [`DK_AB`] with `entry` declaring the revocation store.
fn dk_with_revocations(entry: &str) -> MemoryMap {
    let mut entries = DK_AB.to_vec();
    entries.push(entry);
    parse(&memory(&entries))
}

#[test]
fn a_board_with_two_stores_gets_both_offsets() {
    assert_eq!(
        check(&dk_with_revocations(DK_REVOCATION), &DK_TWO_STORES),
        Ok(vec![
            (REVOCATION_STORE, 0xF_C000),
            (DURABLE_STORE, 0xF_E000)
        ])
    );
}

#[test]
fn a_store_offset_is_from_the_parts_flash_origin() {
    let src = replace_region(
        WL55_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x08000000, LENGTH = 248K\n  \
         REVOCATION_STORE : ORIGIN = 0x0803E000, LENGTH = 4K",
    );
    let part = Part {
        stores: &[REVOCATION_STORE, DURABLE_STORE],
        ..STM32WL55JC
    };
    assert_eq!(
        check(&parse(&src), &part),
        Ok(vec![
            (REVOCATION_STORE, 0x3_E000),
            (DURABLE_STORE, 0x3_F000)
        ])
    );
}

#[test]
fn a_board_must_declare_every_store_it_names_and_no_other() {
    assert_eq!(
        check(&parse(&memory(DK_AB)), &DK_TWO_STORES),
        Err(LayoutError::Missing(REVOCATION_STORE))
    );
    let one_store = Part {
        stores: &[DURABLE_STORE],
        ..NRF52840_DK
    };
    assert_eq!(
        check(&dk_with_revocations(DK_REVOCATION), &one_store),
        Err(LayoutError::Unexpected(REVOCATION_STORE.into()))
    );
}

#[test]
fn two_stores_may_not_share_flash() {
    // One page too high: the list's second page is the identity's first.
    let entry = "REVOCATION_STORE : ORIGIN = 0x000FD000, LENGTH = 8K";
    assert_eq!(
        check(&dk_with_revocations(entry), &DK_TWO_STORES),
        Err(LayoutError::Overlap {
            a: REVOCATION_STORE.into(),
            a_region: region(0xF_D000, 8 * 1024),
            b: DURABLE_STORE.into(),
            b_region: region(0xF_E000, 8 * 1024),
        })
    );
}

#[test]
fn a_second_store_may_not_sit_in_the_image_or_the_staging_slot() {
    for (entry, over) in [
        ("REVOCATION_STORE : ORIGIN = 0x00080000, LENGTH = 8K", FLASH),
        ("REVOCATION_STORE : ORIGIN = 0x000FB000, LENGTH = 8K", DFU),
    ] {
        assert!(
            matches!(
                check(&dk_with_revocations(entry), &DK_TWO_STORES),
                Err(LayoutError::Overlap { a, b, .. }) if a == over && b == REVOCATION_STORE
            ),
            "{entry}"
        );
    }
}

#[test]
fn a_second_store_is_held_to_the_same_shape_as_the_first() {
    for (entry, misaligned) in [
        ("REVOCATION_STORE : ORIGIN = 0x000FC800, LENGTH = 6K", true),
        ("REVOCATION_STORE : ORIGIN = 0x000FD000, LENGTH = 4K", false),
    ] {
        let err = check(&dk_with_revocations(entry), &DK_TWO_STORES).unwrap_err();
        // The message must name the store at fault, not the identity store.
        assert!(err.to_string().starts_with(REVOCATION_STORE), "{err}");
        assert_eq!(
            matches!(err, LayoutError::Misaligned { .. }),
            misaligned,
            "{err}"
        );
        assert_eq!(
            matches!(err, LayoutError::StoreSize { .. }),
            !misaligned,
            "{err}"
        );
    }
    let past_the_part = "REVOCATION_STORE : ORIGIN = 0x00100000, LENGTH = 8K";
    assert!(matches!(
        check(&dk_with_revocations(past_the_part), &DK_TWO_STORES),
        Err(LayoutError::OutsidePart { name, .. }) if name == REVOCATION_STORE
    ));
}

#[test]
fn a_dongle_second_store_may_not_reach_the_open_bootloader() {
    let mut entries = DONGLE_AB.to_vec();
    entries.push("REVOCATION_STORE : ORIGIN = 0x000E0000, LENGTH = 8K");
    let part = Part {
        stores: &[REVOCATION_STORE, DURABLE_STORE],
        ..NRF52840_DONGLE
    };
    assert!(matches!(
        check(&parse(&memory(&entries)), &part),
        Err(LayoutError::Reserved { name, owner: "Nordic Open Bootloader", .. }) if name == REVOCATION_STORE
    ));
}

// --- generated source ----------------------------------------------------

#[test]
fn store_source_defines_every_base_in_hex() {
    let src = store_source(&[
        (REVOCATION_STORE, 0x0003_E000),
        (DURABLE_STORE, 0x0003_F000),
    ]);
    for line in [
        "pub const REVOCATION_STORE_BASE: u32 = 0x0003e000;",
        "pub const DURABLE_STORE_BASE: u32 = 0x0003f000;",
    ] {
        assert!(src.contains(line), "{line} missing from:\n{src}");
    }
    assert_eq!(
        src.matches("/// Flash offset").count(),
        2,
        "each generated constant is documented: {src}"
    );
    assert_eq!(store_source(&[]), "");
}

// --- regions -------------------------------------------------------------

#[test]
fn region_overlap_and_containment_are_half_open() {
    let a = region(0, 0x1000);
    assert!(!a.overlaps(&region(0x1000, 0x1000)));
    assert!(a.overlaps(&region(0xFFF, 1)));
    assert!(a.contains(&region(0, 0x1000)));
    assert!(!a.contains(&region(0xFFF, 2)));
}

/// The file `just flash-nrf52840` and the hardware rig blank the DK's
/// bootloader state with. The probe erases the whole sector it writes to, so
/// one record there is enough, and it must be on that page and nowhere else.
#[test]
fn the_blank_boot_state_image_is_on_the_dks_state_page() {
    let hex = include_str!("../../wayfinder-hil/fixtures/nrf52840-blank-boot-state.hex");
    let state = parse(DK_MEMORY_X).get(BOOTLOADER_STATE).expect("state");
    let [data, ":00000001FF"] = hex.lines().collect::<Vec<_>>()[..] else {
        panic!("one record, then the end of the file: {hex}");
    };
    let bytes: Vec<u8> = (1..data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).expect("hex"))
        .collect();
    let [len, hi, lo, 0, ref blank @ .., _checksum] = bytes[..] else {
        panic!("a data record: {data}");
    };
    assert_eq!(u64::from(u16::from_be_bytes([hi, lo])), state.origin);
    assert_eq!(blank.len(), usize::from(len));
    assert!(blank.iter().all(|&b| b == 0xFF));
    assert_eq!(bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)), 0);
}
