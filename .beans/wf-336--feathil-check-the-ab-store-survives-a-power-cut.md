---
# wf-336
title: 'feat(hil): check the a/b store survives a power cut during a write (design 43 §5 test 1, second half)'
status: todo
type: feature
priority: normal
tags:
    - agent::hil
created_at: 2026-12-13T18:35:52Z
updated_at: 2026-12-31T13:53:57Z
---

🤖 **hil-engineer**: design 43 §5 test 1 has two halves. The first, a credential and clock checkpoint surviving a power cut, is `a_power_cut_restores_the_credential_and_the_clock` (PR to follow on `agent/hil/power-cut-persistence`). The second, the A/B flash store surviving a cut **during** a write, is not written, and it needs a decision before it can be.

**Why it is not a test today:** the harness cuts power with `uhubctl`. Its latency from the command to VBUS dropping is not controlled, and a page write on the nRF52840 takes milliseconds. A test that cuts "around" a write would mostly cut between writes. It would then pass without exercising the torn-write path, which is the vacuous pass design 21 §6.4 is written against.

**Options:**
1. Sweep: issue many writes (repeated `SetAuth`) while cutting at varying delays, and report how many cuts the board saw mid-write. That needs the board to say whether its last boot found a torn slot, which it does not report today (firmware lane, and possibly a new management API field).
2. Leave it to `wayfinder-storage`'s host tests of `FlashStore`, which can tear a write at any byte, and keep the rig to the whole-cut test.

**Recommendation:** option 2 unless a rig run shows a failure the host tests cannot reproduce. Option 1 costs a firmware change and a wire field, all to get a timing the rig cannot guarantee.

---

_Migrated from GitHub issue #336 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._
