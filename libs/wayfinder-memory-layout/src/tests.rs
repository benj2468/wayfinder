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
        Ok(Some(1024 * 1024 - 2 * 4096))
    );
    assert_eq!(
        check(&parse(DONGLE_MEMORY_X), &NRF52840_DONGLE),
        Ok(Some(0xE_0000 - 2 * 4096))
    );
    assert_eq!(check(&parse(F411_MEMORY_X), &STM32F411RE), Ok(None));
    assert_eq!(
        check(&parse(WL55_MEMORY_X), &STM32WL55JC),
        Ok(Some(256 * 1024 - 2 * 2048))
    );
}

#[test]
fn rejects_a_dk_image_grown_over_its_store() {
    let src = replace_region(
        DK_MEMORY_X,
        FLASH,
        "FLASH : ORIGIN = 0x00000000, LENGTH = 1020K",
    );
    assert_eq!(
        check(&parse(&src), &NRF52840_DK),
        Err(LayoutError::Overlap {
            image: region(0, 1020 * 1024),
            store: region(0xF_E000, 8 * 1024),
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
        Err(LayoutError::Misaligned { .. })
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

    let f411_with_store = format!("{F411_MEMORY_X}").replace(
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

// --- generated source ----------------------------------------------------

#[test]
fn store_source_defines_the_base_in_hex() {
    let src = store_source(0x0003_F000);
    assert!(
        src.contains("pub const DURABLE_STORE_BASE: u32 = 0x0003f000;"),
        "{src}"
    );
    assert!(
        src.contains("///"),
        "the generated constant is documented: {src}"
    );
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
