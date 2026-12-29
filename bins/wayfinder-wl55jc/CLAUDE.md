# CLAUDE.md — NUCLEO-WL55JC firmware

**bins/wayfinder-wl55jc** — NUCLEO-WL55JC1 (STM32WL55JC), a LoRa relay on
the **on-die sub-GHz radio**: `lora-phy` over the `SUBGHZSPI` peripheral,
with `libs/lora-link`'s wire format and no external module. Two things about
it differ from every other board here, and each is a silent failure if copied
wrong: its Cortex-M4 has **no FPU** (so `thumbv7em-none-eabi`, not `eabihf`),
and it has **64 KB of SRAM** and gets all of it only because the Cortex-M0+
is never released. Like the Cortex-M boards it builds at `opt-level = "z"`
with fat LTO, and here that is required to fit 256 KB of flash rather than a
preference. The relay has no management port and no log ring (it does not fit
yet — see `docs/design/25-stm32wl55-subghz-node.md`).
