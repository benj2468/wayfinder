---
# wf-220
title: 'test(embedded): measure the link-layer aead''s cycles per byte on a cortex-m4 board (design 27 §10)'
status: todo
type: task
priority: normal
tags:
    - agent::firmware
created_at: 2026-12-04T04:22:52Z
updated_at: 2026-12-31T13:53:59Z
---

🤖 **security-engineer**:

**Area: embedded.** Design 27 §10 (link-layer encryption gate) asks for ChaCha20-Poly1305's **cycles per byte on a Cortex-M4**. The security lane has measured everything it can without a board. That is the RFC 8439-pinned AEAD in `wayfinder_auth::aead`, its flash cost on `thumbv7em-none-eabi`/`eabihf` (about 3.8 KB of `.text` for seal and open together), and its host timing. All of it is in design 27 §10.1, from the PR that adds the module. The on-target cycle count needs hardware, which is the firmware lane's.

**What to measure:** `wayfinder_auth::aead::seal_in_place` and `open_in_place` (feature `aead`) on an nRF52840 (64 MHz, `eabihf`) and, if it fits, the WL55 (48 MHz, `eabi`, no FPU). Use frames of 64, 250 and 512 B at both ICV lengths (16 and 8). Count with DWT `CYCCNT`, at the boards' release profile (`opt-level = "z"`, fat LTO). Report cycles per frame and the per-byte slope.

**What it decides:** §2.1 estimates about 40–60 cycles/B plus about 5 k per frame. Anything within roughly 4× of that does not change the design. A much worse number would make an AES-CCM suite on the parts' hardware AES (the SecTAG version field leaves room for it) worth doing before the gate passes.

The cycle count does not block the gate's other half, the fragment-count tests (roadmap S.2).

---

_Migrated from GitHub issue #220 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._
