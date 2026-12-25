MEMORY
{
  /* nRF52840-DK (PCA10056): 1MB flash in 4 KiB pages, 256KB RAM, no
   * SoftDevice. The A/B layout of design 31 §3.6: this image runs from
   * embassy-boot's ACTIVE slot, behind the bootloader in
   * `bins/wayfinder-nrf52840-boot`. `build.rs` checks the layout against the
   * part (`libs/wayfinder-memory-layout`), derives DURABLE_STORE_BASE and
   * REVOCATION_STORE_BASE from the regions of those names, and emits the `__bootloader_state_*`/`__bootloader_dfu_*`
   * symbols `FirmwareUpdater` reads; the bootloader's own `build.rs` reads
   * this same file for its linker script. So this file is the only statement
   * of the layout, for both images.
   *
   * BOOTLOADER: embassy-boot, at 0 where the core boots. Design 31's 24 KiB
   *   allowance; the release bootloader is 3,512 bytes. Not this image's to
   *   write: it is flashed once, from its own crate, and no update replaces it.
   * BOOTLOADER_STATE: one page, the swap state machine. Erased (as after a
   *   chip erase) it reads as "boot ACTIVE".
   * FLASH: embassy-boot's ACTIVE slot, where this image links and runs.
   * DFU: the staging slot, one page larger than ACTIVE.
   * REVOCATION_STORE: the revocation list, two pages (design 40), so that a
   *   reset does not make this node trust a revoked one again.
   * DURABLE_STORE: the identity store, two pages, at the address it has
   *   always had, so the node's identity survives the move onto this layout.
   *
   * **Flashing.** The bootloader has to be at 0 before this image can run:
   * `just flash-nrf52840` downloads both. A bare `cargo run --release` here
   * writes only ACTIVE, which is right on a DK that already has the
   * bootloader and wrong on any other (a blank chip boots nothing, and one
   * still holding a pre-A/B image boots that image's stale vector table).
   *
   * RAM: the whole part. Nothing reserves RAM below the application; the
   * bootloader uses the bottom 16 KiB only while it runs, which is this
   * image's stack, and keeps clear of `.uninit` at the top. `just
   * stack-budget` is what checks the stack still fits. */
  BOOTLOADER : ORIGIN = 0x00000000, LENGTH = 24K
  BOOTLOADER_STATE : ORIGIN = 0x00006000, LENGTH = 4K
  FLASH : ORIGIN = 0x00007000, LENGTH = 488K
  DFU : ORIGIN = 0x00081000, LENGTH = 492K
  REVOCATION_STORE : ORIGIN = 0x000FC000, LENGTH = 8K
  DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K
  RAM : ORIGIN = 0x20000000, LENGTH = 256K
}
