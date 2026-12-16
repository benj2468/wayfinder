---
# wf-71
title: 'refactor(wayfinder-log): stop pulling float and u128 formatting into bare-metal images'
status: completed
type: task
priority: normal
tags:
    - 'area::embedded'
    - 'effort::S'
    - 'type::refactor'
created_at: 2026-09-28T04:44:43Z
updated_at: 2026-09-28T04:44:47Z
---

> Imported from GitLab wf-69, opened 2026-09-13, closed 2026-09-26.

~13 KiB of every bare-metal image is `core`'s float and 128-bit integer
formatting machinery, and **nothing in this firmware logs a float**. It is
dead weight on all three boards.

Measured on `bins/wayfinder-wl55jc` (`cargo bloat --release -n 22`), visible
entries only:

| symbol | size |
|---|---|
| `core::fmt::float::float_to_decimal_common_exact::<f64>` | 3.3 KiB |
| `flt2dec::strategy::dragon::mul_pow10` | 2.1 KiB |
| `flt2dec::strategy::dragon::format_shortest` | 1.9 KiB |
| `flt2dec::strategy::grisu::format_shortest_opt` | 1.8 KiB |
| `<u128>::_fmt_inner` | 1.7 KiB |

plus `dragon::format_exact` and friends in the tail — the STM32F411 image
measured ~15 KiB for `flt2dec` alone.

## Cause

Not a stray call site, which is why grepping for `{}` on a float finds
nothing. `tracing_core::field::Visit` is consumed as **`dyn Visit`**, so
every method is in the vtable and reachable regardless of whether anything
calls it. `wayfinder-log` implements only `record_debug` and relies on the
trait's defaults — its own comment says so:

> `libs/wayfinder-log/src/rtt.rs:172`: "through to `record_debug`, so
> implementing it alone covers every type."

Those defaults (`record_f64`, `record_i128`, `record_u128`) format the value
via `Debug`, which is what drags `flt2dec` and `u128::_fmt_inner` in. LTO
cannot strip them because the vtable keeps them live.

## Fix

Override the three in the bare-metal visitor (`rtt.rs`) so they do not route
through `Debug`:

- `record_i128`/`record_u128` — render with the existing integer path,
  narrowing or splitting rather than calling `u128`'s formatter.
- `record_f64` — needs a decision on rendering. The project's logging rules
  (root `CLAUDE.md`) say trace fields are metadata: macs, lengths, seqnos,
  TTL. No float fields exist today. Options, cheapest first: a `<f64>`
  placeholder; or a scaled-integer rendering such as `{}.{:03}` from
  `(v * 1000.0) as i64`, which keeps three decimals with no `flt2dec`.

Leave `subscriber.rs` alone — it is the host layer, where this costs nothing.

## Verification

- `cargo bloat --release --crates` before/after on `bins/wayfinder-wl55jc`;
  expect `std` to drop from 37.1 KiB.
- `just stack-budget` still passes on all four boards.
- `cargo nextest run -p wayfinder-log` — the ring and filter tests are
  unaffected; add one asserting a float field renders as intended, since the
  point is that the *value* no longer round-trips through `Debug`.

## Why it matters beyond tidiness

`bins/wayfinder-wl55jc` has 46,732 bytes of flash spare and the management
port needs +75,480, so every KiB is load-bearing there. Both nRF boards get
the same reduction for free. See design 25 §9.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-13.

Part of wf-75 — the measured budget and the two routes to closing the 28.8 KiB flash gap live there.

---

_Migrated from GitHub issue [#71](https://github.com/benj2468/wayfinder/issues/71), opened by benj2468._
