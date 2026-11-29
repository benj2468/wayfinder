//! A Cortex-M board's flash layout, read from its `memory.x` and checked when
//! the board is built.
//!
//! A board keeps two things in flash: its image, in `memory.x`'s `FLASH`
//! region, and the durable identity store, two erase pages `FlashStore`
//! ping-pongs between. Both used to be written down twice — `memory.x` for the
//! linker, and a hand-computed `DURABLE_STORE_BASE` in the board's Rust — and
//! nothing compared them. An overlap still built, linked and booted; the
//! damage came later, when a store write erased code or a reflash wrote over
//! the node's identity seed.
//!
//! Now `memory.x` is the only statement. It names the store as a
//! `DURABLE_STORE` region, and the board's `build.rs` calls [`build_script`],
//! which parses the file, checks it against the [`Part`] it describes, and
//! writes the store's offset into `OUT_DIR` for the firmware to `include!`.
//! The two cannot drift apart, and a bad layout fails the build.
//!
//! The parser reads only the forms the boards use (see [`MemoryMap::parse`])
//! and rejects everything else: a gate that guessed at an expression would pass
//! a layout it had not read.

use std::fmt;

/// The `MEMORY` region the linker places the image in.
pub const FLASH: &str = "FLASH";
/// The `MEMORY` region the linker places RAM sections in.
pub const RAM: &str = "RAM";
/// The `MEMORY` region the durable identity store occupies. The linker never
/// places anything in it; it exists so `memory.x` states the store.
pub const DURABLE_STORE: &str = "DURABLE_STORE";

/// How many erase pages `FlashStore` ping-pongs between.
pub const STORE_PAGES: u64 = 2;

/// A span of the address space: `origin..origin + length`.
///
/// `u64`, not `u32`, so that `end` of a region reaching the top of a 32-bit
/// address space cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// First address in the region.
    pub origin: u64,
    /// Size in bytes.
    pub length: u64,
}

impl Region {
    /// One past the last address in the region.
    pub const fn end(&self) -> u64 {
        self.origin + self.length
    }

    /// Whether `self` and `other` share at least one address.
    pub const fn overlaps(&self, other: &Region) -> bool {
        self.origin < other.end() && other.origin < self.end()
    }

    /// Whether every address of `other` is in `self`.
    pub const fn contains(&self, other: &Region) -> bool {
        self.origin <= other.origin && other.end() <= self.end()
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}..{:#010x}", self.origin, self.end())
    }
}

/// The regions of a `memory.x`'s `MEMORY` block, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMap {
    regions: Vec<(String, Region)>,
}

/// Why a `memory.x` could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// A `/*` with no closing `*/`.
    UnterminatedComment,
    /// No `MEMORY { … }` block.
    NoMemoryBlock,
    /// Something other than whitespace or a comment outside the block.
    OutsideBlock(String),
    /// A token or form the parser does not accept, with what it expected.
    Unexpected {
        /// What was found (empty at end of input).
        found: String,
        /// What would have been accepted there.
        expected: &'static str,
    },
    /// A number or sum that does not fit in 64 bits, or goes below zero.
    Overflow(String),
    /// The same region named twice.
    Duplicate(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnterminatedComment => write!(f, "unterminated /* comment"),
            Self::NoMemoryBlock => write!(f, "no MEMORY {{ … }} block"),
            Self::OutsideBlock(s) => write!(f, "unsupported text outside MEMORY: {s:?}"),
            Self::Unexpected { found, expected } => {
                write!(f, "expected {expected}, found {found:?}")
            }
            Self::Overflow(s) => write!(f, "value out of range: {s}"),
            Self::Duplicate(name) => write!(f, "region {name} is declared twice"),
        }
    }
}

impl std::error::Error for ParseError {}

impl MemoryMap {
    /// Parse a `memory.x`.
    ///
    /// Accepts `/* … */` comments and exactly one `MEMORY { … }` block whose
    /// entries are `NAME : ORIGIN = <expr>, LENGTH = <expr>`, where `<expr>`
    /// is a sum or difference of integer literals — decimal or `0x` hex, with
    /// an optional `K` or `M` suffix. Anything else is an error, including
    /// region attributes (`FLASH (rx)`), the `org`/`len` abbreviations and
    /// any other linker-script command.
    pub fn parse(src: &str) -> Result<Self, ParseError> {
        let _ = src;
        todo!()
    }

    /// The region called `name`, if the file declares one.
    pub fn get(&self, name: &str) -> Option<Region> {
        let _ = name;
        todo!()
    }

    /// Every region, in file order.
    pub fn regions(&self) -> impl Iterator<Item = (&str, Region)> {
        self.regions.iter().map(|(n, r)| (n.as_str(), *r))
    }
}

/// The silicon a board's layout is checked against: facts from the part's
/// reference manual and the board's factory contents, never from `memory.x`.
#[derive(Debug, Clone, Copy)]
pub struct Part {
    /// The part's programmable flash.
    pub flash: Region,
    /// Its flash erase-page size.
    pub page_size: u64,
    /// Whether the board keeps a durable store (and so must declare
    /// [`DURABLE_STORE`]) or must not declare one.
    pub has_store: bool,
    /// Flash that something other than this image owns, by name — the nRF
    /// dongle's MBR and Open Bootloader. Neither image nor store may touch it.
    pub reserved: &'static [(&'static str, Region)],
}

const K: u64 = 1024;

/// The nRF52840-DK (PCA10056): 1 MiB of flash at 0 in 4 KiB pages, nothing
/// reserved now that no SoftDevice is linked.
pub const NRF52840_DK: Part = Part {
    flash: Region {
        origin: 0,
        length: 1024 * K,
    },
    page_size: 4 * K,
    has_store: true,
    reserved: &[],
};

/// The nRF52840 dongle (PCA10059): the DK's silicon, but shipped with Nordic's
/// MBR in the bottom 4 KiB and its Open Bootloader, with the MBR parameter and
/// settings pages, in the top 128 KiB. DFU, the only way to reflash it without
/// a probe, depends on both. The board's `memory.x` says why the top
/// reservation is deliberately a whole 128 KiB.
pub const NRF52840_DONGLE: Part = Part {
    reserved: &[
        (
            "Nordic MBR",
            Region {
                origin: 0,
                length: 4 * K,
            },
        ),
        (
            "Nordic Open Bootloader",
            Region {
                origin: 0xE_0000,
                length: 128 * K,
            },
        ),
    ],
    ..NRF52840_DK
};

/// The NUCLEO-F411RE: 512 KiB of flash at `0x0800_0000`. A LoRa relay with no
/// identity to keep, so no store. Its sectors are 16–128 KiB, not uniform
/// pages; `page_size` is the smallest, and unused while it has no store.
pub const STM32F411RE: Part = Part {
    flash: Region {
        origin: 0x0800_0000,
        length: 512 * K,
    },
    page_size: 16 * K,
    has_store: false,
    reserved: &[],
};

/// The NUCLEO-WL55JC1: 256 KiB of flash at `0x0800_0000` in 2 KiB pages.
pub const STM32WL55JC: Part = Part {
    flash: Region {
        origin: 0x0800_0000,
        length: 256 * K,
    },
    page_size: 2 * K,
    has_store: true,
    reserved: &[],
};

/// Why a layout is unsafe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// A region this board needs is not declared.
    Missing(&'static str),
    /// A region the checker does not know, or a store on a board with none.
    Unexpected(String),
    /// A region is empty.
    Empty(String),
    /// A region reaches outside the part's flash.
    OutsidePart {
        /// The region's name.
        name: String,
        /// Where it is.
        region: Region,
        /// The part's flash.
        part: Region,
    },
    /// The image region and the store share flash.
    Overlap {
        /// The image region.
        image: Region,
        /// The store.
        store: Region,
    },
    /// The store does not start on an erase-page boundary.
    Misaligned {
        /// The store.
        store: Region,
        /// The part's erase-page size.
        page_size: u64,
    },
    /// The store is not exactly [`STORE_PAGES`] erase pages.
    StoreSize {
        /// The store.
        store: Region,
        /// The size `FlashStore` uses.
        expected: u64,
    },
    /// A region reaches into flash something else owns.
    Reserved {
        /// The region's name.
        name: String,
        /// Where it is.
        region: Region,
        /// What owns the flash it touches.
        owner: &'static str,
        /// Where that is.
        reserved: Region,
    },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "memory.x declares no {name} region"),
            Self::Unexpected(name) => write!(
                f,
                "memory.x declares {name}, which this board must not have"
            ),
            Self::Empty(name) => write!(f, "{name} is empty"),
            Self::OutsidePart { name, region, part } => {
                write!(
                    f,
                    "{name} ({region}) reaches outside the part's flash ({part})"
                )
            }
            Self::Overlap { image, store } => {
                write!(f, "FLASH ({image}) overlaps DURABLE_STORE ({store})")
            }
            Self::Misaligned { store, page_size } => write!(
                f,
                "DURABLE_STORE ({store}) does not start on a {page_size:#x}-byte erase page"
            ),
            Self::StoreSize { store, expected } => write!(
                f,
                "DURABLE_STORE ({store}) must be exactly {expected:#x} bytes ({STORE_PAGES} erase pages)"
            ),
            Self::Reserved {
                name,
                region,
                owner,
                reserved,
            } => write!(f, "{name} ({region}) reaches into the {owner} ({reserved})"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// Check `map` against `part`, returning the store's offset from the start of
/// the part's flash — the `base_offset` `FlashStore::new` takes on both HALs
/// — or `None` on a board with no store.
pub fn check(map: &MemoryMap, part: &Part) -> Result<Option<u32>, LayoutError> {
    let _ = (map, part);
    todo!()
}

/// The Rust source `build_script` writes for a store at `offset`.
pub fn store_source(offset: u32) -> String {
    let _ = offset;
    todo!()
}

/// The whole of a Cortex-M board's `build.rs`.
///
/// Reads `memory.x` from the crate root, [`check`]s it against `part` and
/// panics — failing the build — on a layout it cannot read or that is unsafe.
/// Otherwise copies it into `OUT_DIR` for `cortex-m-rt`'s `link.x` and, on a
/// board with a store, writes `OUT_DIR/durable_store.rs` defining
/// `DURABLE_STORE_BASE` for the firmware to `include!`.
pub fn build_script(part: &Part) {
    let _ = part;
    todo!()
}

#[cfg(test)]
mod tests;
