---
# wf-73
title: 'refactor(auth): shrink the crypto footprint on a constrained board'
status: draft
type: task
priority: normal
tags:
    - area::auth
    - area::embedded
    - effort::M
    - needs-design
    - type::refactor
created_at: 2026-09-28T04:44:53Z
updated_at: 2026-12-16T04:20:10Z
parent: wf-75
---

> Imported from GitLab wf-71, opened 2026-09-13.

Crypto is 33.6 KiB of flash on `bins/wayfinder-wl55jc` — 16% of a 256 KB
part, and the second-largest block after the routing core. An investigation
ticket: what the size buys, and whether a cheaper implementation of the same
guarantees exists.

**None of this is about weakening the guarantees.** Ed25519 membership under
a per-mesh trust anchor is what makes a node a member; X25519 agreement is
what pairwise keys need. The question is purely implementation size.

## The measurement

`cargo bloat --release --crates`, relay image at `opt-level = "z"` + fat LTO:

| crate | flash |
|---|---|
| `curve25519_dalek` | 15.0 KiB |
| `sha2` | 10.8 KiB |
| `blake2` | 4.3 KiB |
| `wayfinder_auth` | 2.6 KiB |
| `digest` | 0.9 KiB |

Largest single functions:

| function | size |
|---|---|
| `sha2::sha512::compress512` | **10.3 KiB** |
| `blake2::Blake2sVarCore::compress` | 4.3 KiB |
| `curve25519_dalek::backend::serial::u32::scalar::Scalar29::mul` | 3.8 KiB |
| `Scalar29::montgomery_mul` | 1.9 KiB |
| `curve25519_dalek::scalar::Scalar::reduce` | 1.9 KiB |

Note `sha2`'s 10.8 KiB is **essentially one function**: `compress512` is a
fully unrolled SHA-512 round. That is the single most promising item here.

## What to investigate

- **A rolled SHA-512.** 10.3 KiB for one function is an unrolling choice, not
  an algorithmic floor. Does `sha2` expose a compact path, and if not, what
  does a loop-based SHA-512 cost in flash versus the extra cycles? Ed25519
  signing/verification is not on any hot path here — a board verifies an OGM
  every few seconds, not every frame — so the trade looks favourable, but
  measure it (`libs/wayfinder-bench` has the signature-verification path).
- **Whether `blake2` earns 4.3 KiB.** It sits alongside `sha2` for a
  different job in `wayfinder-auth`; if both are needed, fine, but two hash
  families on a 256 KB part is worth a second look. Establish first what
  uses it and whether the same guarantee can come from the hash already
  linked.
- **`curve25519-dalek` backend and feature selection.** The image is using
  the 32-bit serial backend (`Scalar29`). Check what the alternatives cost
  here, and whether any features are on that this node does not use.
- **`ed25519-dalek` / `x25519-dalek` feature audit.** Anything enabled for
  the host build leaking into the `no_std` graph.

## Constraints

- `libs/wayfinder-auth`'s `no_std` core must keep doing verification plus
  X25519 agreement; the `std`-gated `Authority` (the CA) is not on a board
  and is irrelevant here.
- Any change must keep the host and embedded sides producing identical
  results — a board and the CA disagreeing about a signature is the worst
  possible outcome. `libs/wayfinder-auth`'s existing tests are the gate, and
  a cross-check against a known-answer vector would be worth adding.
- Cycle cost matters for certificate renewal on a board (design 24), so any
  speed regression should be measured, not assumed harmless.

Part of the "fit a full node on a 256 KB / 64 KB part" effort.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-13.

Part of wf-75 — the measured budget and the two routes to closing the 28.8 KiB flash gap live there.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-26.

Findings so far (GitLab !198 implements the first):

**Rolled SHA-512: done in GitLab !198.** `sha2` 0.10.9 already ships a rolled round behind `force-soft-compact`, so no fork is needed. It's exposed as `wayfinder-auth/compact-sha512` and each board opts in. F411 −9,808 B, both nRF −9,840 B, **ESP32 −43,368 B** (Xtensa's unrolled `compress512` alone was 44,839 B). Host timing puts the speed cost within noise; the curve arithmetic dominates. RFC 8032 known answers now run under both builds in CI.

**`blake2`: keep it.** It isn't redundant with `sha2`: it produces the derived MAC (`mac.rs`), cert fingerprints (`cert.rs`), the X25519 seed (`key.rs`), and pairwise keys and tags (`pairwise.rs`). All of those are on the wire or persisted, so replacing it would be a protocol migration to save 4.3 KiB. `blake2` 0.10 has no compact backend either.

**Feature audit: clean.** In the board graph, `curve25519-dalek` has only `digest` on: no `precomputed-tables`, no `alloc`, no `std`. `ed25519-dalek` has no `fast` or `std`, and `x25519-dalek` has `static_secrets` only.

**Still open:** comparing `curve25519_dalek_backend="fiat"` against the default `serial` (`Scalar29`) backend on Cortex-M. That's the remaining question on this issue.

---

_Migrated from GitHub issue #73 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Re-measured at HEAD (footprint-engineer, 2026-12-19)

Measured at `f4080668`, `bins/wayfinder-wl55jc`, `--release` (`opt-level = "z"`, fat LTO, profile `wl55jc`). Two toolchains, because they differ here (wf-pbkg): CI's 1.96.1 through `just stack-budget-wl55jc`, and the devShell's nightly 1.99.0 (2026-08-13) through `cargo build --release`. Flash is `.vector_table + .text + .rodata + .data` and statics `.data + .bss`, from `readelf -SW`; per crate is `cargo bloat --release --crates`; per symbol `nm -S --size-sort -C`. Flash figures include the checkout's path in panic locations (wf-v848), so compare them only with a build from the same path.

| crate | Sept | now (nightly) |
|---|---|---|
| `curve25519_dalek` | 15.0 KiB | 15.0 KiB |
| `sha2` | 10.8 KiB | **910 B** (#211, `compact-sha512`) |
| `blake2` | 4.3 KiB | 4.3 KiB |
| `wayfinder_auth` | 2.6 KiB | 2.9 KiB |
| `digest` | 0.9 KiB | 918 B |

**The last open question, the `fiat` backend: measured, and it is not a lever.** Built with `RUSTFLAGS='-C link-arg=-Tlink.x -C link-arg=-Tdefmt.x --cfg curve25519_dalek_backend="fiat"'` into a scratch `CARGO_TARGET_DIR`, against a baseline built the same way without the `cfg` (26 `fiat_*` symbols in the image confirm it took effect; `fiat-crypto` 0.2.9 is already in the board's `Cargo.lock`):

| | `serial` (default) | `fiat` | Δ |
|---|---|---|---|
| `.text` | 154,004 | 154,600 | **+596** |
| flash | 214,376 | 214,972 | +596 |
| curve symbols (`curve25519`/`fiat_` in `nm`) | 15,742 | 16,312 | +570 |
| deepest stack chain | 15,452 | 15,308 | −144 |
| statics | 29,452 | 29,452 | 0 |

`fiat` replaces only the field arithmetic. `Scalar29` (the 3.8 KiB `mul`, `montgomery_mul`, `reduce`) is the same in both. So the default backend is already the smaller one on Cortex-M4.

With that, every item under "What to investigate" is answered: rolled SHA-512 done (#211), `blake2` kept for wire reasons, the feature audit clean, `fiat` larger. **I suggest scrapping this bean**: nothing left in it would make the image smaller without changing the crypto (which is out of scope here by its own terms). Status left for Ben.
