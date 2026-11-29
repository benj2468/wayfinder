//! `cortex-m-rt` linker-script plumbing, plus the flash-layout check.
//!
//! `wayfinder_memory_layout::build_script` copies `memory.x` into `OUT_DIR`
//! for `link.x` (pulled in via `.cargo/config.toml`'s `-C link-arg=-Tlink.x`),
//! after checking it against the part. A layout it cannot read, or one whose
//! image and durable store could overlap or leave the part, fails the build.
//! On a board with a store it also writes `OUT_DIR/durable_store.rs`, the
//! `DURABLE_STORE_BASE` the firmware `include!`s, so `memory.x` is the only
//! statement of where the store lives.

fn main() {
    wayfinder_memory_layout::build_script(&wayfinder_memory_layout::NRF52840_DONGLE);
}
