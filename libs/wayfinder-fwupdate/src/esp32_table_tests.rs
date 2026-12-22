//! The ESP32 board's real `partitions.csv` against what [`EspOtaHandshake`]
//! and the board's slot assume of it (design 31 §3.6).
//!
//! `partitions.csv` is the ESP32's `memory.x`: the only statement of where
//! anything lives, written to the part by `espflash` and read back by the
//! firmware at runtime. A wrong row is found on a board, as a slot that will
//! not open or a store written over. Each property below is decidable from
//! the file, so it is checked here rather than on a bench.
//!
//! The file is parsed the way `espflash` reads it (name, type, subtype,
//! offset, size), turned into the binary table the bootloader reads, and
//! handed to `esp-bootloader-esp-idf`'s own parser and `Ota`, so the checks
//! are the library's as well as this file's.
//!
//! The S3 and C6 take no updates yet, but their tables hold the same two
//! stores, so the checks on those run against all three files.

use esp_bootloader_esp_idf::ota::Ota;
use esp_bootloader_esp_idf::partitions::DataPartitionSubType;
use esp_bootloader_esp_idf::partitions::PartitionType;
use esp_bootloader_esp_idf::partitions::read_partition_table;

use crate::esp_ota::OtaSlot;

/// The board's partition table, as committed.
const CSV: &str = include_str!("../../../bins/wayfinder-esp32/partitions.csv");

/// Every ESP board's table, by board.
const TABLES: [(&str, &str); 3] = [
    ("esp32", CSV),
    (
        "esp32s3",
        include_str!("../../../bins/wayfinder-esp32s3/partitions.csv"),
    ),
    (
        "esp32c6",
        include_str!("../../../bins/wayfinder-esp32c6/partitions.csv"),
    ),
];

/// The smallest module every ESP board's table is laid out for: 4 MiB of flash.
const FLASH_LEN: u32 = 4 * 1024 * 1024;
/// Where the partition table sits; everything below it is the bootloader.
const TABLE_AT: u32 = 0x8000;
/// The table's own sector.
const TABLE_END: u32 = TABLE_AT + 0x1000;
/// The flash erase sector.
const SECTOR: u32 = 0x1000;
/// An `app` partition must start on an MMU page.
const APP_ALIGN: u32 = 0x1_0000;
/// Where the durable store has always been. `identity.rs` finds it by label,
/// but a store that moves loses the node's identity on the reflash.
const STORE_AT: u32 = 0x3F_0000;

/// One row of the CSV.
#[derive(Debug, Clone)]
struct Row {
    name: String,
    ty: String,
    subtype: String,
    offset: u32,
    size: u32,
}

fn number(field: &str) -> u32 {
    let field = field.trim();
    match field
        .strip_prefix("0x")
        .or_else(|| field.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16).unwrap(),
        None => field.parse().unwrap(),
    }
}

fn rows() -> Vec<Row> {
    rows_of(CSV)
}

fn rows_of(csv: &str) -> Vec<Row> {
    csv.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split(',').map(str::trim).collect();
            Row {
                name: f[0].to_owned(),
                ty: f[1].to_owned(),
                subtype: f[2].to_owned(),
                offset: number(f[3]),
                size: number(f[4]),
            }
        })
        .collect()
}

fn row(name: &str) -> Row {
    row_of(CSV, name)
}

fn row_of(csv: &str, name: &str) -> Row {
    rows_of(csv)
        .into_iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("partitions.csv declares no `{name}`"))
}

/// The binary table the bootloader reads at `0x8000`, as `espflash` writes
/// it from the CSV (no MD5 row: the tests' library has `validation` off).
fn binary(rows: &[Row]) -> Vec<u8> {
    let mut out = vec![0xFF; 0xC00];
    for (i, r) in rows.iter().enumerate() {
        let e = &mut out[32 * i..32 * (i + 1)];
        let (ty, sub) = match (r.ty.as_str(), r.subtype.as_str()) {
            ("app", "factory") => (0x00, 0x00),
            ("app", "ota_0") => (0x00, 0x10),
            ("app", "ota_1") => (0x00, 0x11),
            ("data", "ota") => (0x01, 0x00),
            ("data", "phy") => (0x01, 0x01),
            ("data", "nvs") => (0x01, 0x02),
            ("data", "undefined") => (0x01, 0x06),
            other => panic!("unexpected partition type {other:?}"),
        };
        e[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        e[2] = ty;
        e[3] = sub;
        e[4..8].copy_from_slice(&r.offset.to_le_bytes());
        e[8..12].copy_from_slice(&r.size.to_le_bytes());
        e[12..28].fill(0);
        e[12..12 + r.name.len()].copy_from_slice(r.name.as_bytes());
        e[28..32].fill(0);
    }
    out
}

/// A flash holding only the table, for the library to read it from.
struct TableFlash(Vec<u8>);

impl embedded_storage::ReadStorage for TableFlash {
    type Error = core::convert::Infallible;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let at = (offset - TABLE_AT) as usize;
        bytes.copy_from_slice(&self.0[at..at + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        FLASH_LEN as usize
    }
}

impl embedded_storage::Storage for TableFlash {
    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
        unreachable!("the layout checks never write")
    }
}

#[test]
fn the_table_has_two_equal_ota_slots_and_no_factory_image() {
    let rows = rows();
    let apps: Vec<&Row> = rows.iter().filter(|r| r.ty == "app").collect();
    let names: Vec<&str> = apps.iter().map(|r| r.subtype.as_str()).collect();
    // No `factory`: with one, a blank `otadata` boots it rather than `ota_0`,
    // and `EspOtaHandshake` reads a blank `otadata` as "running `ota_0`".
    assert_eq!(names, ["ota_0", "ota_1"], "app partitions");
    let (ota_0, ota_1) = (row("ota_0"), row("ota_1"));
    // An image built to fill one slot must fit the other.
    assert_eq!(ota_0.size, ota_1.size, "the two slots differ in size");
    for app in apps {
        assert_eq!(
            app.offset % APP_ALIGN,
            0,
            "{} is not on a 64 KiB page",
            app.name
        );
    }
}

#[test]
fn otadata_is_the_two_sectors_the_library_requires() {
    let otadata = row("otadata");
    assert_eq!(
        (otadata.ty.as_str(), otadata.subtype.as_str()),
        ("data", "ota")
    );
    assert_eq!(otadata.size, 2 * SECTOR);
}

#[test]
fn the_durable_store_keeps_its_offset_and_room_for_its_two_pages() {
    for (board, csv) in TABLES {
        let store = row_of(csv, "wayfinder");
        assert_eq!(
            store.offset, STORE_AT,
            "{board}: moving the store loses the node's identity"
        );
        assert!(
            store.size >= 2 * SECTOR,
            "{board}: FlashStore ping-pongs two pages"
        );
    }
}

#[test]
fn every_board_has_a_revocation_store_of_its_own() {
    // Found by label at runtime; without it the board forgets every
    // revocation on a reset (design 40 §3.4).
    for (board, csv) in TABLES {
        let store = row_of(csv, "wf_revoke");
        assert_eq!(
            (store.ty.as_str(), store.subtype.as_str()),
            ("data", "undefined"),
            "{board}"
        );
        assert!(
            store.size >= 2 * SECTOR,
            "{board}: FlashStore ping-pongs two pages"
        );
    }
}

#[test]
fn every_partition_is_sector_aligned_inside_the_part_and_disjoint() {
    for (board, csv) in TABLES {
        let mut rows = rows_of(csv);
        rows.sort_by_key(|r| r.offset);
        let mut end = TABLE_END;
        for r in &rows {
            let name = &r.name;
            assert_eq!(r.offset % SECTOR, 0, "{board}: {name} is not aligned");
            assert_eq!(r.size % SECTOR, 0, "{board}: {name} is not whole sectors");
            assert!(r.offset >= end, "{board}: {name} overlaps what is below it");
            end = r.offset + r.size;
        }
        assert!(end <= FLASH_LEN, "{board}: the table runs past 4 MiB");
    }
}

#[test]
fn the_library_finds_both_slots_and_opens_otadata() {
    let mut flash = TableFlash(binary(&rows()));
    let mut buf = vec![0u8; 0xC00];
    let table = read_partition_table(&mut flash, &mut buf).unwrap();
    for slot in [OtaSlot::Ota0, OtaSlot::Ota1] {
        let entry = slot.find(&table).unwrap();
        assert!(entry.is_some(), "the library finds no {slot:?}");
    }
    let otadata = table
        .find_partition(PartitionType::Data(DataPartitionSubType::Ota))
        .unwrap()
        .unwrap();
    let mut region = TableFlash(Vec::new());
    assert!(
        Ota::new(otadata.as_embedded_storage(&mut region), 2).is_ok(),
        "Ota::new refuses the table's otadata"
    );
}
