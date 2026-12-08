//! Derives the bootloader's linker script from the DK's A/B flash layout.
//!
//! The layout is design 31 §3.6's, stated once in `memory.x` form
//! ([`BOARD_LAYOUT`]). The application links into its `FLASH` region, which is
//! embassy-boot's ACTIVE slot; this bootloader links into its `BOOTLOADER`
//! region. This script parses the layout, puts it through the same
//! [`wayfinder_memory_layout::check`] the application's own build runs, and
//! writes the bootloader's script with
//! [`wayfinder_memory_layout::bootloader_script`] (unit-tested there): the
//! `BOOTLOADER` region as `FLASH`, the first [`BOOT_RAM`] bytes of `RAM`, and
//! the six `__bootloader_*` offsets `BootLoaderConfig::from_linkerfile_blocking`
//! reads.
//!
//! A layout the application's build would refuse fails this build too, so a
//! bootloader cannot be built against a layout no image can use.
//!
//! **Until the DK moves onto it**, the layout lives in this crate
//! (`dk-layout.x`) while the DK's own `memory.x` still links the image at 0.
//! Two checks keep the pair honest in the meantime: the layout must keep the
//! durable store exactly where the DK keeps it now (the node's identity must
//! not move), and once the DK's `memory.x` declares a `BOOTLOADER` region this
//! build fails, asking for [`BOARD_LAYOUT`] to point there and `dk-layout.x`
//! to go.
//!
//! **Why RAM stops at [`BOOT_RAM`].** The application keeps its fault guard and
//! fault record in `.uninit`, which survives a reset because nothing writes
//! it. `flip-link` puts the application's statics, `.uninit` last, at the
//! *top* of RAM (`0x2003ff60` on the DK as of this script), and that is
//! precisely where a bootloader linked over the whole of RAM would put its
//! stack. Every reset passes through the bootloader, so it would trash the
//! record of the fault that caused the reset, and the consecutive-fault count
//! that stops a deterministic fault from reboot-looping. The bottom of RAM is
//! the application's stack under `flip-link`, which it never expects to find
//! intact, so the bootloader stays there. The DK's stack region is
//! ~160 KB; `just stack-budget` fails long before it could shrink under
//! [`BOOT_RAM`].

use std::path::PathBuf;

use wayfinder_memory_layout::BOOTLOADER;
use wayfinder_memory_layout::DURABLE_STORE;
use wayfinder_memory_layout::MemoryMap;
use wayfinder_memory_layout::NRF52840_DK;

/// RAM the bootloader links into, from the start of the board's `RAM`. Its
/// largest user is embassy-boot's one-page swap buffer (4 KiB) on the stack;
/// the rest is a few hundred bytes of `embassy-nrf` statics and call frames.
const BOOT_RAM: u64 = 16 * 1024;

/// The A/B layout this bootloader boots, relative to this crate.
const BOARD_LAYOUT: &str = "dk-layout.x";

/// The DK application's linker layout, relative to this crate.
const DK_MEMORY_X: &str = "../wayfinder-nrf52840/memory.x";

fn main() {
    // A build script is where a panic is the error report: cargo prints it and
    // fails the build.
    let var = |name: &str| {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is unset")))
    };
    let manifest = var("CARGO_MANIFEST_DIR");
    let out = var("OUT_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    let read = |file: &str| -> (PathBuf, MemoryMap) {
        let path = manifest.join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let map = MemoryMap::parse(&src)
            .unwrap_or_else(|e| panic!("{}: cannot read the flash layout: {e}", path.display()));
        (path, map)
    };
    let (path, map) = read(BOARD_LAYOUT);
    let (dk_path, dk) = read(DK_MEMORY_X);
    let part = &NRF52840_DK;
    wayfinder_memory_layout::check(&map, part)
        .unwrap_or_else(|e| panic!("{}: unsafe flash layout: {e}", path.display()));

    assert!(
        dk.get(BOOTLOADER).is_none(),
        "{} now declares the A/B layout: point BOARD_LAYOUT at it and delete {}",
        dk_path.display(),
        path.display()
    );
    assert_eq!(
        map.get(DURABLE_STORE),
        dk.get(DURABLE_STORE),
        "{} moves the durable store from where {} keeps it, which would lose the node's identity",
        path.display(),
        dk_path.display()
    );

    let script = wayfinder_memory_layout::bootloader_script(&map, part, BOOT_RAM)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let dest = out.join("memory.x");
    std::fs::write(&dest, script).unwrap_or_else(|e| panic!("writing {}: {e}", dest.display()));
    println!("cargo:rustc-link-search={}", out.display());
}
