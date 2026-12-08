//! Derives the bootloader's linker script from the DK's A/B flash layout.
//!
//! The layout is design 31 §3.6's, stated once in `memory.x` form
//! ([`BOARD_LAYOUT`]). The application links into its `FLASH` region, which is
//! embassy-boot's ACTIVE slot; this bootloader links into its `BOOTLOADER`
//! region. This script parses the layout, puts it through the same
//! [`wayfinder_memory_layout::check`] the application's own build runs, and
//! writes the bootloader's script from it:
//!
//! - `FLASH` is the `BOOTLOADER` region: to `cortex-m-rt`'s `link.x`, the
//!   region the vector table and code go in;
//! - `RAM` is the first [`BOOT_RAM`] bytes of the board's `RAM`, and no more;
//! - the six `__bootloader_*` symbols `BootLoaderConfig::from_linkerfile_blocking`
//!   reads: offsets into the flash device of STATE, ACTIVE and DFU.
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
use wayfinder_memory_layout::BOOTLOADER_STATE;
use wayfinder_memory_layout::DFU;
use wayfinder_memory_layout::DURABLE_STORE;
use wayfinder_memory_layout::FLASH;
use wayfinder_memory_layout::MemoryMap;
use wayfinder_memory_layout::NRF52840_DK;
use wayfinder_memory_layout::RAM;
use wayfinder_memory_layout::Region;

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

    let get = |name: &str| -> Region {
        map.get(name).unwrap_or_else(|| {
            panic!(
                "{}: no {name} region, so there is no A/B layout to boot (design 31 §3.6)",
                path.display()
            )
        })
    };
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

    let boot = get(BOOTLOADER);
    let state = get(BOOTLOADER_STATE);
    let active = get(FLASH);
    let dfu = get(DFU);
    let ram = get(RAM);
    assert!(
        ram.length >= BOOT_RAM,
        "{}: RAM is {} bytes, under the bootloader's {BOOT_RAM}",
        path.display(),
        ram.length
    );

    // Offsets into the flash device, not addresses: `from_linkerfile_blocking`
    // hands them to `BlockingPartition::new(flash, start, len)`. The nRF's
    // flash starts at 0, so here the two coincide.
    let base = part.flash.origin;
    let offset = |addr: u64| addr - base;
    let script = format!(
        "/* Generated by bins/wayfinder-nrf52840-boot/build.rs from {BOARD_LAYOUT}.\n   \
         Edit that file, not this one. */\n\
         MEMORY\n{{\n  \
         FLASH : ORIGIN = {:#010x}, LENGTH = {:#x}\n  \
         RAM : ORIGIN = {:#010x}, LENGTH = {BOOT_RAM:#x}\n}}\n\n\
         __bootloader_state_start = {:#010x};\n\
         __bootloader_state_end = {:#010x};\n\
         __bootloader_active_start = {:#010x};\n\
         __bootloader_active_end = {:#010x};\n\
         __bootloader_dfu_start = {:#010x};\n\
         __bootloader_dfu_end = {:#010x};\n",
        boot.origin,
        boot.length,
        ram.origin,
        offset(state.origin),
        offset(state.end()),
        offset(active.origin),
        offset(active.end()),
        offset(dfu.origin),
        offset(dfu.end()),
    );
    let dest = out.join("memory.x");
    std::fs::write(&dest, script).unwrap_or_else(|e| panic!("writing {}: {e}", dest.display()));
    println!("cargo:rustc-link-search={}", out.display());
}
