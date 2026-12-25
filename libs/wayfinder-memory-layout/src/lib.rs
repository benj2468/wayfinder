//! A Cortex-M board's flash layout, read from its `memory.x` and checked when
//! the board is built.
//!
//! A board keeps its image in flash, in `memory.x`'s `FLASH` region, and beside
//! it one or more durable stores, each two erase pages `FlashStore` ping-pongs
//! between: the node's identity, and on a board that keeps one, its revocation
//! list (design 40). The image and the identity store used to be written down twice — `memory.x` for the
//! linker, and a hand-computed `DURABLE_STORE_BASE` in the board's Rust — and
//! nothing compared them. An overlap still built, linked and booted; the
//! damage came later, when a store write erased code or a reflash wrote over
//! the node's identity seed.
//!
//! Now `memory.x` is the only statement. It names each store as a region
//! ([`DURABLE_STORE`], [`REVOCATION_STORE`]), and the board's `build.rs` calls
//! [`build_script`], which parses the file, checks it against the [`Part`] it
//! describes, and writes each store's offset into `OUT_DIR` for the firmware to
//! `include!`.
//! The two cannot drift apart, and a bad layout fails the build.
//!
//! A board laid out for A/B firmware updates (design 31 §3.6) adds three more
//! regions — `embassy-boot`'s own, its swap state and the staging slot — and
//! [`check`] also makes the sizing checks `embassy-boot` would otherwise make
//! by panicking in the bootloader on a board, plus the one nothing makes: that
//! the first image the part runs starts where the core boots. [`build_script`]
//! then defines the linker symbols the updater reads, so `memory.x` stays the
//! one statement there too.
//!
//! The parser reads only the forms the boards use (see [`MemoryMap::parse`])
//! and rejects everything else: a gate that guessed at an expression would pass
//! a layout it had not read.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fmt;

/// The `MEMORY` region the linker places the image in.
pub const FLASH: &str = "FLASH";
/// The `MEMORY` region the linker places RAM sections in.
pub const RAM: &str = "RAM";
/// The `MEMORY` region the durable identity store occupies. The linker never
/// places anything in it; it exists so `memory.x` states the store.
pub const DURABLE_STORE: &str = "DURABLE_STORE";
/// The `MEMORY` region the revocation list occupies (design 40), on a board
/// that keeps one. A store of its own because the list is written on a
/// different cadence from the identity, and an A/B store holds one blob.
pub const REVOCATION_STORE: &str = "REVOCATION_STORE";

/// The `MEMORY` region `embassy-boot` itself occupies, on a board laid out
/// for A/B updates (design 31 §3.6). The image never runs from it.
pub const BOOTLOADER: &str = "BOOTLOADER";
/// The `MEMORY` region holding `embassy-boot`'s swap state machine.
pub const BOOTLOADER_STATE: &str = "BOOTLOADER_STATE";
/// The `MEMORY` region an update is staged into before the swap.
pub const DFU: &str = "DFU";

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
        let src = strip_comments(src)?;
        let start = src.find("MEMORY").ok_or(ParseError::NoMemoryBlock)?;
        let before = src[..start].trim();
        if !before.is_empty() {
            return Err(ParseError::OutsideBlock(before.into()));
        }
        let mut tokens = Tokens::new(&src[start + "MEMORY".len()..]);
        tokens.expect_punct('{')?;
        let mut regions: Vec<(String, Region)> = Vec::new();
        loop {
            match tokens.next() {
                Some(Token::Punct('}')) => break,
                Some(Token::Ident(name)) => {
                    tokens.expect_punct(':')?;
                    tokens.expect_keyword("ORIGIN")?;
                    tokens.expect_punct('=')?;
                    let origin = tokens.expr()?;
                    tokens.expect_punct(',')?;
                    tokens.expect_keyword("LENGTH")?;
                    tokens.expect_punct('=')?;
                    let length = tokens.expr()?;
                    if regions.iter().any(|(n, _)| *n == name) {
                        return Err(ParseError::Duplicate(name.into()));
                    }
                    regions.push((name.into(), Region { origin, length }));
                }
                other => return Err(unexpected(other, "a region name or `}`")),
            }
        }
        let after = tokens.rest().trim();
        if !after.is_empty() {
            return Err(ParseError::OutsideBlock(after.into()));
        }
        Ok(Self { regions })
    }

    /// The region called `name`, if the file declares one.
    pub fn get(&self, name: &str) -> Option<Region> {
        self.regions
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, r)| *r)
    }

    /// Every region, in file order.
    pub fn regions(&self) -> impl Iterator<Item = (&str, Region)> {
        self.regions.iter().map(|(n, r)| (n.as_str(), *r))
    }
}

/// `src` with every `/* … */` replaced by a space, so a comment still
/// separates the tokens either side of it.
fn strip_comments(src: &str) -> Result<String, ParseError> {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(open) = rest.find("/*") {
        out.push_str(&rest[..open]);
        out.push(' ');
        let close = rest[open + 2..]
            .find("*/")
            .ok_or(ParseError::UnterminatedComment)?;
        rest = &rest[open + 2 + close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    /// A name: starts with a letter or `_`.
    Ident(&'a str),
    /// A literal, suffix included: starts with a digit.
    Number(&'a str),
    /// Any other single character.
    Punct(char),
}

fn unexpected(found: Option<Token<'_>>, expected: &'static str) -> ParseError {
    let found = match found {
        None => String::new(),
        Some(Token::Ident(s) | Token::Number(s)) => s.into(),
        Some(Token::Punct(c)) => c.into(),
    };
    ParseError::Unexpected { found, expected }
}

struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Tokens<'a> {
    fn new(src: &'a str) -> Self {
        Self { rest: src }
    }

    fn rest(&self) -> &'a str {
        self.rest
    }

    fn peek(&self) -> Option<Token<'a>> {
        self.scan().map(|(t, _)| t)
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let (token, rest) = self.scan()?;
        self.rest = rest;
        Some(token)
    }

    fn scan(&self) -> Option<(Token<'a>, &'a str)> {
        let s = self.rest.trim_start();
        let first = s.chars().next()?;
        if first.is_ascii_alphanumeric() || first == '_' {
            let len = s
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(s.len());
            let word = &s[..len];
            let token = if first.is_ascii_digit() {
                Token::Number(word)
            } else {
                Token::Ident(word)
            };
            Some((token, &s[len..]))
        } else {
            Some((Token::Punct(first), &s[first.len_utf8()..]))
        }
    }

    fn expect_punct(&mut self, c: char) -> Result<(), ParseError> {
        match self.next() {
            Some(Token::Punct(p)) if p == c => Ok(()),
            other => Err(unexpected(
                other,
                match c {
                    '{' => "`{`",
                    ':' => "`:`",
                    '=' => "`=`",
                    ',' => "`,`",
                    _ => "punctuation",
                },
            )),
        }
    }

    fn expect_keyword(&mut self, keyword: &'static str) -> Result<(), ParseError> {
        match self.next() {
            Some(Token::Ident(word)) if word == keyword => Ok(()),
            other => Err(unexpected(
                other,
                if keyword == "ORIGIN" {
                    "`ORIGIN`"
                } else {
                    "`LENGTH`"
                },
            )),
        }
    }

    /// `literal (('+' | '-') literal)*`.
    fn expr(&mut self) -> Result<u64, ParseError> {
        let mut value = self.literal()?;
        loop {
            let op = match self.peek() {
                Some(Token::Punct(op @ ('+' | '-'))) => op,
                _ => return Ok(value),
            };
            self.next();
            let rhs = self.literal()?;
            value = if op == '+' {
                value.checked_add(rhs)
            } else {
                value.checked_sub(rhs)
            }
            .ok_or_else(|| ParseError::Overflow(format!("{value} {op} {rhs}")))?;
        }
    }

    /// Decimal or `0x` hex, with an optional `K` or `M` suffix.
    fn literal(&mut self) -> Result<u64, ParseError> {
        let word = match self.next() {
            Some(Token::Number(word)) => word,
            other => return Err(unexpected(other, "an integer literal")),
        };
        let bad = || ParseError::Unexpected {
            found: word.into(),
            expected: "decimal or 0x hex, optionally suffixed K or M",
        };
        let (digits, scale) = if let Some(d) = word.strip_suffix('K') {
            (d, 1024)
        } else if let Some(d) = word.strip_suffix('M') {
            (d, 1024 * 1024)
        } else {
            (word, 1)
        };
        let (digits, radix) = match digits.strip_prefix("0x") {
            Some(hex) => (hex, 16),
            None => (digits, 10),
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return Err(bad());
        }
        u64::from_str_radix(digits, radix)
            .ok()
            .and_then(|v| v.checked_mul(scale))
            .ok_or_else(|| ParseError::Overflow(word.into()))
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
    /// The store regions the board's firmware opens, in address order: it must
    /// declare every one of these and no other store. Empty on a board that
    /// keeps nothing. Each name becomes a `<name>_BASE` constant
    /// ([`store_source`]).
    pub stores: &'static [&'static str],
    /// Flash that something other than this image owns, by name — the nRF
    /// dongle's MBR and Open Bootloader. Neither image nor store may touch it.
    pub reserved: &'static [(&'static str, Region)],
    /// Where the core starts executing after reset: the region the first
    /// image runs from (`FLASH`, or `BOOTLOADER` on an A/B layout) must start
    /// here. On the dongle it is where the Open Bootloader jumps, not 0.
    pub boot_origin: u64,
    /// The flash write size `embassy-boot` is built with on this part, or
    /// `None` if the part has no A/B update layout and must not declare
    /// [`BOOTLOADER`], [`BOOTLOADER_STATE`] or [`DFU`]. It sizes the STATE
    /// region's swap-progress words.
    pub update_write_size: Option<u64>,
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
    stores: &[REVOCATION_STORE, DURABLE_STORE],
    reserved: &[],
    boot_origin: 0,
    update_write_size: Some(4),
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
    boot_origin: 0x1000,
    // No revocation store yet: design 40 §8 gives the dongle its own change.
    stores: &[DURABLE_STORE],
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
    stores: &[],
    reserved: &[],
    boot_origin: 0x0800_0000,
    update_write_size: None,
};

/// The NUCLEO-WL55JC1: 256 KiB of flash at `0x0800_0000` in 2 KiB pages.
pub const STM32WL55JC: Part = Part {
    flash: Region {
        origin: 0x0800_0000,
        length: 256 * K,
    },
    page_size: 2 * K,
    stores: &[DURABLE_STORE],
    reserved: &[],
    boot_origin: 0x0800_0000,
    update_write_size: None,
};

/// Why a layout is unsafe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// A region this board needs is not declared.
    Missing(&'static str),
    /// A region the checker does not know, a store the board does not keep, or
    /// an update region on a part whose A/B layout is not supported yet.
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
    /// Two flash regions share at least one address.
    Overlap {
        /// The first region's name, in the order the check visits them.
        a: String,
        /// Where it is.
        a_region: Region,
        /// The second region's name.
        b: String,
        /// Where it is.
        b_region: Region,
    },
    /// An A/B region does not start and end on erase-page boundaries.
    NotWholePages {
        /// The region's name.
        name: String,
        /// Where it is.
        region: Region,
        /// The part's erase-page size.
        page_size: u64,
    },
    /// The first image the part runs does not start where the core boots.
    BootOrigin {
        /// `FLASH`, or `BOOTLOADER` on an A/B layout.
        name: &'static str,
        /// Where it is.
        region: Region,
        /// Where the core starts executing.
        boot_origin: u64,
    },
    /// `DFU` is not at least one erase page larger than the image, the
    /// scratch page `embassy-boot`'s swap needs.
    DfuTooSmall {
        /// The image region (`embassy-boot`'s ACTIVE).
        active: Region,
        /// The staging region.
        dfu: Region,
        /// The part's erase-page size.
        page_size: u64,
    },
    /// `BOOTLOADER_STATE` cannot hold the swap progress for an image this
    /// size: `embassy-boot` needs `(2 + 4 * pages) * write_size` bytes.
    StateTooSmall {
        /// The state region.
        state: Region,
        /// The bytes it needs.
        needed: u64,
    },
    /// A store does not start on an erase-page boundary.
    Misaligned {
        /// The store's region name.
        name: String,
        /// The store.
        store: Region,
        /// The part's erase-page size.
        page_size: u64,
    },
    /// A store is not exactly [`STORE_PAGES`] erase pages.
    StoreSize {
        /// The store's region name.
        name: String,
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
            Self::Overlap {
                a,
                a_region,
                b,
                b_region,
            } => write!(f, "{a} ({a_region}) overlaps {b} ({b_region})"),
            Self::NotWholePages {
                name,
                region,
                page_size,
            } => write!(
                f,
                "{name} ({region}) is not whole {page_size:#x}-byte erase pages"
            ),
            Self::BootOrigin {
                name,
                region,
                boot_origin,
            } => write!(
                f,
                "{name} ({region}) must start at {boot_origin:#010x}, where the core boots"
            ),
            Self::DfuTooSmall {
                active,
                dfu,
                page_size,
            } => write!(
                f,
                "DFU ({dfu}) must be at least one {page_size:#x}-byte page larger than FLASH ({active})"
            ),
            Self::StateTooSmall { state, needed } => write!(
                f,
                "BOOTLOADER_STATE ({state}) needs at least {needed:#x} bytes for the swap progress"
            ),
            Self::Misaligned {
                name,
                store,
                page_size,
            } => write!(
                f,
                "{name} ({store}) does not start on a {page_size:#x}-byte erase page"
            ),
            Self::StoreSize {
                name,
                store,
                expected,
            } => write!(
                f,
                "{name} ({store}) must be exactly {expected:#x} bytes ({STORE_PAGES} erase pages)"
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

/// Check `map` against `part`, returning each store's name and its offset from
/// the start of the part's flash — the `base_offset` `FlashStore::new` takes on
/// both HALs — in the order of [`Part::stores`].
///
/// On a part with an [`update_write_size`](Part::update_write_size), `map`
/// may also lay the board out for `embassy-boot` A/B updates (design 31
/// §3.6) by declaring all three of [`BOOTLOADER`], [`BOOTLOADER_STATE`] and
/// [`DFU`]; `FLASH` is then the bootloader's ACTIVE slot. The checks are the
/// ones `embassy-boot` otherwise makes at runtime, on a board, by panicking
/// in the bootloader: ACTIVE, DFU and STATE are whole erase pages, DFU is at
/// least a page larger than ACTIVE, and STATE holds the swap progress.
pub fn check(map: &MemoryMap, part: &Part) -> Result<Vec<(&'static str, u32)>, LayoutError> {
    const UPDATE: [&str; 3] = [BOOTLOADER, BOOTLOADER_STATE, DFU];
    for (name, _) in map.regions() {
        let known = name == FLASH
            || name == RAM
            || part.stores.contains(&name)
            || (UPDATE.contains(&name) && part.update_write_size.is_some());
        if !known {
            return Err(LayoutError::Unexpected(name.into()));
        }
    }
    let get = |name: &'static str| map.get(name).ok_or(LayoutError::Missing(name));
    let image = get(FLASH)?;
    get(RAM)?;
    let stores = part
        .stores
        .iter()
        .map(|&name| Ok((name, get(name)?)))
        .collect::<Result<Vec<_>, LayoutError>>()?;
    // All three or none: a layout with a bootloader and nowhere to stage, or
    // a DFU slot with no bootloader to swap it in, is a half-done edit.
    let update = if UPDATE.iter().any(|n| map.get(n).is_some()) {
        Some((get(BOOTLOADER)?, get(BOOTLOADER_STATE)?, get(DFU)?))
    } else {
        None
    };

    // Every region in flash, in address order on the layouts design 31 gives,
    // which is the order an overlap is reported in.
    let mut in_flash: Vec<(&'static str, Region)> = Vec::new();
    if let Some((boot, state, _)) = update {
        in_flash.push((BOOTLOADER, boot));
        in_flash.push((BOOTLOADER_STATE, state));
    }
    in_flash.push((FLASH, image));
    if let Some((_, _, dfu)) = update {
        in_flash.push((DFU, dfu));
    }
    in_flash.extend(&stores);
    for &(name, region) in &in_flash {
        if region.length == 0 {
            return Err(LayoutError::Empty(name.into()));
        }
        if !part.flash.contains(&region) {
            return Err(LayoutError::OutsidePart {
                name: name.into(),
                region,
                part: part.flash,
            });
        }
        if let Some((owner, reserved)) = part.reserved.iter().find(|(_, r)| r.overlaps(&region)) {
            return Err(LayoutError::Reserved {
                name: name.into(),
                region,
                owner,
                reserved: *reserved,
            });
        }
    }

    let (first, first_region) = match update {
        Some((boot, _, _)) => (BOOTLOADER, boot),
        None => (FLASH, image),
    };
    if first_region.origin != part.boot_origin {
        return Err(LayoutError::BootOrigin {
            name: first,
            region: first_region,
            boot_origin: part.boot_origin,
        });
    }

    let mut offsets = Vec::with_capacity(stores.len());
    for (name, store) in stores {
        let offset = store.origin - part.flash.origin;
        if !offset.is_multiple_of(part.page_size) {
            return Err(LayoutError::Misaligned {
                name: name.into(),
                store,
                page_size: part.page_size,
            });
        }
        let expected = STORE_PAGES * part.page_size;
        if store.length != expected {
            return Err(LayoutError::StoreSize {
                name: name.into(),
                store,
                expected,
            });
        }
        // `FlashStore` takes a `u32`; only a part with over 4 GiB of flash
        // could put a store beyond it.
        let offset = u32::try_from(offset).map_err(|_| LayoutError::OutsidePart {
            name: name.into(),
            region: store,
            part: part.flash,
        })?;
        offsets.push((name, offset));
    }

    if let Some((_, state, dfu)) = update {
        let page = part.page_size;
        for (name, region) in [(BOOTLOADER_STATE, state), (FLASH, image), (DFU, dfu)] {
            let whole = (region.origin - part.flash.origin).is_multiple_of(page)
                && region.length.is_multiple_of(page);
            if !whole {
                return Err(LayoutError::NotWholePages {
                    name: name.into(),
                    region,
                    page_size: page,
                });
            }
        }
    }

    for (i, &(a, a_region)) in in_flash.iter().enumerate() {
        if let Some(&(b, b_region)) = in_flash[i + 1..]
            .iter()
            .find(|(_, r)| r.overlaps(&a_region))
        {
            return Err(LayoutError::Overlap {
                a: a.into(),
                a_region,
                b: b.into(),
                b_region,
            });
        }
    }

    if let (Some((_, state, dfu)), Some(write_size)) = (update, part.update_write_size) {
        let page = part.page_size;
        if dfu.length < image.length + page {
            return Err(LayoutError::DfuTooSmall {
                active: image,
                dfu,
                page_size: page,
            });
        }
        // embassy-boot's `assert_partitions`: a magic word, a validity word,
        // then two progress words per page for the swap and two for a revert.
        let needed = (2 + 4 * (image.length / page)) * write_size;
        if state.length < needed {
            return Err(LayoutError::StateTooSmall { state, needed });
        }
    }

    Ok(offsets)
}

/// The Rust source `build_script` writes for the stores [`check`] returned: a
/// `<name>_BASE` constant each. Empty for a board with none.
pub fn store_source(stores: &[(&'static str, u32)]) -> String {
    stores
        .iter()
        .map(|(name, offset)| {
            format!(
                "/// Flash offset of `{name}`'s A/B page pair, from the start of the part's\n\
                 /// flash. Derived by `build.rs` from `memory.x`'s `{name}` region, which is\n\
                 /// the only statement of where that store lives.\n\
                 pub const {name}_BASE: u32 = {offset:#010x};\n"
            )
        })
        .collect()
}

/// The linker symbols `embassy-boot`'s `FirmwareUpdaterConfig::from_linkerfile`
/// reads, for a map with an A/B layout; empty for one without.
///
/// They are **offsets into the flash device**, measured from `part`'s flash
/// origin, not addresses: `from_linkerfile` hands them straight to
/// `Partition::new(flash, start, end - start)`. The two coincide only on a
/// part whose flash starts at 0 (the nRF52840); on an STM32 an address would
/// point the updater past the end of its flash. `build_script` appends them
/// to the `memory.x` it hands the linker, so the board's file stays a bare
/// `MEMORY` block this crate parses.
///
/// Call this only on a map [`check`] accepted against `part`: that is what
/// guarantees both regions lie inside `part.flash`, so the subtraction cannot
/// underflow.
pub fn linker_symbols(map: &MemoryMap, part: &Part) -> String {
    let (Some(state), Some(dfu)) = (map.get(BOOTLOADER_STATE), map.get(DFU)) else {
        return String::new();
    };
    let base = part.flash.origin;
    format!(
        "\n/* embassy-boot's FirmwareUpdater, derived by build.rs from the regions above:\n   \
         offsets into the flash device, not addresses. */\n\
         __bootloader_state_start = {:#010x};\n\
         __bootloader_state_end = {:#010x};\n\
         __bootloader_dfu_start = {:#010x};\n\
         __bootloader_dfu_end = {:#010x};\n",
        state.origin - base,
        state.end() - base,
        dfu.origin - base,
        dfu.end() - base,
    )
}

/// Why [`bootloader_script`] cannot write a bootloader's linker script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootScriptError {
    /// The map has no A/B layout to boot: it lacks this region.
    Missing(&'static str),
    /// The map's `RAM` region is smaller than the RAM the bootloader is given.
    RamTooSmall {
        /// The `RAM` region's length.
        ram: u64,
        /// The RAM the bootloader asked for.
        boot_ram: u64,
    },
}

impl fmt::Display for BootScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(
                f,
                "no {name} region, so there is no A/B layout to boot (design 31 §3.6)"
            ),
            Self::RamTooSmall { ram, boot_ram } => {
                write!(f, "RAM is {ram} bytes, under the bootloader's {boot_ram}")
            }
        }
    }
}

impl std::error::Error for BootScriptError {}

/// The linker script for an `embassy-boot` bootloader booting `map`'s A/B
/// layout: a `MEMORY` block and the six `__bootloader_*` symbols
/// `BootLoaderConfig::from_linkerfile_blocking` reads.
///
/// - `FLASH` is `map`'s [`BOOTLOADER`] region: to `cortex-m-rt`'s `link.x`,
///   where the vector table and code go.
/// - `RAM` is the first `boot_ram` bytes of `map`'s `RAM`, and no more, so the
///   bootloader cannot reach the application's `.uninit` at the top.
/// - The symbols are **offsets into the flash device** of STATE, ACTIVE
///   (`map`'s [`FLASH`]) and DFU, as in [`linker_symbols`].
///
/// Call this only on a map [`check`] accepted against `part`.
pub fn bootloader_script(
    map: &MemoryMap,
    part: &Part,
    boot_ram: u64,
) -> Result<String, BootScriptError> {
    let get = |name: &'static str| map.get(name).ok_or(BootScriptError::Missing(name));
    let boot = get(BOOTLOADER)?;
    let state = get(BOOTLOADER_STATE)?;
    let active = get(FLASH)?;
    let dfu = get(DFU)?;
    let ram = get(RAM)?;
    if ram.length < boot_ram {
        return Err(BootScriptError::RamTooSmall {
            ram: ram.length,
            boot_ram,
        });
    }
    let base = part.flash.origin;
    Ok(format!(
        "/* The bootloader's linker script, generated by its build.rs from the\n   \
         board's A/B layout. Edit that layout, not this. */\n\
         MEMORY\n{{\n  \
         FLASH : ORIGIN = {:#010x}, LENGTH = {:#x}\n  \
         RAM : ORIGIN = {:#010x}, LENGTH = {boot_ram:#x}\n}}\n\n\
         /* embassy-boot's BootLoaderConfig: offsets into the flash device,\n   \
         not addresses. */\n\
         __bootloader_state_start = {:#010x};\n\
         __bootloader_state_end = {:#010x};\n\
         __bootloader_active_start = {:#010x};\n\
         __bootloader_active_end = {:#010x};\n\
         __bootloader_dfu_start = {:#010x};\n\
         __bootloader_dfu_end = {:#010x};\n",
        boot.origin,
        boot.length,
        ram.origin,
        state.origin - base,
        state.end() - base,
        active.origin - base,
        active.end() - base,
        dfu.origin - base,
        dfu.end() - base,
    ))
}

/// The whole of a Cortex-M board's `build.rs`.
///
/// Reads `memory.x` from the crate root, [`check`]s it against `part` and
/// panics — failing the build — on a layout it cannot read or that is unsafe.
/// Otherwise copies it into `OUT_DIR` for `cortex-m-rt`'s `link.x` and, on a
/// board with a store, writes `OUT_DIR/durable_store.rs` defining a
/// `<name>_BASE` per store for the firmware to `include!`. On a board with an A/B
/// layout it also writes [`linker_symbols`] to `OUT_DIR/bootloader_symbols.x`
/// and links it with `-T`.
///
/// **The symbols are their own script, not appended to the `memory.x` copy.**
/// `link.x` names `memory.x` by a bare relative path, and lld resolves that
/// against the working directory before any `-L` path. Cargo links from the
/// crate's own directory, where the hand-written `memory.x` is, so the copy
/// in `OUT_DIR` is never the one read: symbols appended to it never reached
/// the linker, and `FirmwareUpdaterConfig::from_linkerfile_blocking` failed
/// to link (undefined `__bootloader_dfu_start`). No crate has a
/// `bootloader_symbols.x` of its own to shadow this one.
pub fn build_script(part: &Part) {
    use std::path::PathBuf;

    // A build script is where a panic is the error report: cargo prints it and
    // fails the build, which is the point.
    let var = |name: &str| {
        PathBuf::from(
            std::env::var_os(name)
                .unwrap_or_else(|| panic!("{name} is unset; call this from a build.rs")),
        )
    };
    let manifest = var("CARGO_MANIFEST_DIR");
    let out = var("OUT_DIR");
    let write = |name: &str, contents: &str| {
        let path = out.join(name);
        std::fs::write(&path, contents)
            .unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
    };
    let path = manifest.join("memory.x");
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-changed=build.rs");

    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let map = MemoryMap::parse(&src)
        .unwrap_or_else(|e| panic!("{}: cannot read the flash layout: {e}", path.display()));
    let stores = check(&map, part)
        .unwrap_or_else(|e| panic!("{}: unsafe flash layout: {e}", path.display()));

    write("memory.x", &src);
    let symbols = linker_symbols(&map, part);
    if !symbols.is_empty() {
        write("bootloader_symbols.x", &symbols);
        println!("cargo:rustc-link-arg=-Tbootloader_symbols.x");
    }
    if !stores.is_empty() {
        write("durable_store.rs", &store_source(&stores));
    }
    println!("cargo:rustc-link-search={}", out.display());
}

#[cfg(test)]
mod tests;
