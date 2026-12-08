MEMORY
{
  /* The nRF52840-DK's flash laid out for A/B firmware updates: design 31
   * §3.6, numbers verbatim. A `memory.x`-format file that `build.rs` reads,
   * checks against the part with the same `wayfinder_memory_layout::check`
   * the DK's own build runs, and turns into this bootloader's linker script.
   * The linker never reads this file.
   *
   * It is the layout the DK *will* run, not the one it runs: the DK's
   * `bins/wayfinder-nrf52840/memory.x` still links the image at 0, so this
   * bootloader is not flashed on any board yet. The PR that moves the DK onto
   * this layout copies these regions into the DK's `memory.x`, points
   * `build.rs`'s BOARD_LAYOUT at it and deletes this file, so there is again
   * one statement of the layout.
   *
   * BOOTLOADER: `embassy-boot`, at 0 where the core boots. Design 31's 24 KiB
   *   allowance; the release bootloader is 3,512 bytes.
   * BOOTLOADER_STATE: one page, the swap state machine.
   * FLASH: embassy-boot's ACTIVE slot, where the application runs.
   * DFU: the staging slot, one page larger than ACTIVE.
   * 0xFC000..0xFE000 is left free for design 40's revocation store.
   * DURABLE_STORE: the identity store, where the DK keeps it today.
   * RAM: the whole part; the bootloader takes only its bottom 16 KiB (see
   *   `build.rs`). */
  BOOTLOADER : ORIGIN = 0x00000000, LENGTH = 24K
  BOOTLOADER_STATE : ORIGIN = 0x00006000, LENGTH = 4K
  FLASH : ORIGIN = 0x00007000, LENGTH = 488K
  DFU : ORIGIN = 0x00081000, LENGTH = 492K
  DURABLE_STORE : ORIGIN = 0x000FE000, LENGTH = 8K
  RAM : ORIGIN = 0x20000000, LENGTH = 256K
}
