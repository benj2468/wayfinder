---
# wf-l485
title: 'feat(routing): break ties in a full table by how many neighbours send through us'
status: completed
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-24T22:25:54Z
updated_at: 2027-01-01T18:59:23Z
---

🤖 **routing-engineer**: from design 63 §4 and decision 4.

A full table drops the row idle longest (#564). When one member sends to every address, all its rows look as fresh as HQ's, and the tie goes to age. With that member next to HQ, 40 radios, 32 slots and 8 seeds, 4 packets/s to each address took others' traffic to HQ from 98.5% to 90.5% (worst seed 79.6%).

Breaking the tie by how many neighbours recently sent through us gave 97.4% (worst 91.6%) and changed nothing in the other cells. Build and commands: `9aa6a52e`, `sim/scenarios/keep_rule.py`, rule `used-senders`. The prototype counts senders over the last three adverts of the originator, in a hash map.

To do:

- [x] Have the two cells rerun by someone else first (`--traffic hog:4:1`, rules `used` and `used-senders`): one build measured the 7 points, the first build of design 63 saw 1.
- [x] Find a count that fits one or two bytes a row, and measure the board cost.
- [x] Failing test first: a busy member's rows do not push out a destination several neighbours use.

## Rerun (2027-01-01)

🤖 **routing-engineer**: the same role that measured the 7 points, so not an independent check by another role, but a separate run on `9aa6a52e`'s own build (`uv sync` in a clean worktree at that commit, so the `wayfinder_py` is that commit's), `WF_SLOTS=32`, 40 radios, to HQ, 4 packets/s to each address.

**The 7 points hold.** Seeds 0-7 give design 63 §4's table to the digit (the sim is deterministic per seed, so a rerun of the same eight seeds only shows the build is the same). Over seeds 0-31:

| hog at | `used` mean (worst) | `used-senders` mean (worst) | `senders` mean (worst) |
|---|---|---|---|
| radio 1, next to HQ | 90.5 (68.2) | **96.9** (61.8) | 98.9 (93.2) |
| radio 20, mid-grid | 99.0 (93.7) | 99.0 (93.8) | 99.0 (93.6) |
| radio 39, far corner | 98.9 (93.4) | 98.9 (93.4) | 99.0 (93.7) |

Next to HQ, per seed (rounded to the point): the tie-breaker is ahead on 27 of 32 seeds, level on 3 (15, 16, 22) and behind on 2: seed 14 (68 against 62) and seed 29 (97 against 96). Seed 14 is where both rules do worst; it was not traced. `senders` alone (design 63 §4's "neighbours sending through us" as the whole score) has no bad seed here, but decision 1 keeps #564's order as the score, and this rerun does not reopen that.

**Other cells unchanged over 32 seeds**, `used` against `used-senders`: `both` to HQ 99.0 (93.6) / 99.0 (93.6), from HQ 82.5 (80.5) / 82.5 (80.5); `pairs` 99.2 (98.6) / 99.2 (98.6).

So the tie-breaker is worth building, and seed 14 is the case to trace once the real count exists: the one seed where the tie-breaker loses by more than a point.

Each run takes about 3 s, so the next measurement can use 32 seeds or more.

## Summary of Changes

🤖 **routing-engineer**: `OriginatorRecord::senders` (`libs/batman/src/lib.rs`), one byte: which of four buckets of senders (a mixed fold of the sender's MAC, this node for its own packets) handed over a packet for the row since its last OGM (low nibble) and in the round before (high). A new OGM shifts it (`libs/batman/src/engine.rs:2609`). Relays set it in `note_used_by` (`engine.rs:350`), called by `relay_next_hop` (`engine.rs:374`) on every relayed unicast, probe, credential packet and multicast copy (`engine.rs:3425`, `3555`, `3682`, `3748`). Packets this node sends set it through `note_used`, which `CentralRouter` already calls (`libs/wayfinder/src/lib.rs:3097`, `3915`). The full-table eviction (`engine.rs:2466`) breaks a tie in `idle_rounds` by the fewer buckets set, before age. The engine is the one every board and host runs.

**Measured** on `054fc983` (branch `agent/routing/l485-m4x2-measure`: `9aa6a52e`'s measurement build plus rule `used-m4x2`, which keeps this PR's byte with `sender_bit` and `sender_count` copied verbatim, sets it for the same `from` with this node for its own packets, and shifts it on the same new-seqno OGM), seeds 0-31, 40 radios, to HQ:

    WF_KEEP_RULE=<rule> WF_SLOTS=32 uv run python sim/scenarios/keep_rule.py \
        --traffic hog:4:1 --nodes 40 --seeds $(seq 0 31)

Hog next to HQ: `used` 90.5% (worst 68.2), hash-map `used-senders` 96.9 (61.8), this byte (`used-m4x2`) **96.9** (61.8), the same to the second decimal (96.88). `both` (to HQ 99.0, from HQ 82.5), `pairs` (99.2), and the hog mid-grid (`hog:4:20`, 99.0) or far corner (`hog:4:39`, 98.9): the same as `used` to the decimal. An earlier build of this rule gave 96.8, and two other variants (two 8-bit masks, one mask cleared every other round) were measured beside it; that build was never pushed and is lost, so those numbers are withdrawn.

**Board cost** (WL55JC, the tightest): statics unchanged at 33,428 B (the byte fits in the record's padding; `OriginatorRecord` is 152 B on the host before and after), flash +164 B (234,012 → 234,176).

Seed 14, where the tie-breaker does worst (61.8% against 68.2%), is wf-vm28.
