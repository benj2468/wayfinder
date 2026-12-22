---
# wf-r3sn
title: 'fix(routing): a restarted node is cut off past its first hop for minutes'
status: completed
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-22T04:24:51Z
updated_at: 2026-12-22T04:24:51Z
---

Found by running 1,500 random simulated meshes with restarts, moves and packet loss.

**What happens.** A node numbers its OGMs from 1 on every boot. Relays hold the old, higher number, and are meant to accept the restart after 30 s (`OGM_SEQNO_RESET_PROTECTION`). That correction only counted numbers more than 16 behind the old one. A number 1 to 16 behind read as an ordinary late copy, which is no evidence at all, so the correction never fired:

- a node that restarts before its 17th OGM is in that band from the start;
- a relay past the first hop first hears the restart partway up, because the hop before it held the first numbers back.

The relay then refuses to pass the OGMs on until the counter passes the old value, one OGM interval at a time, and that interval is up to 32 s by default. The route behind it ages out. The first hop itself keeps working, so the node looks healthy from next door.

Flooded broadcasts share the code with a band of 64. A quiet node sends few, so its ARP could go unanswered for much longer.

**Measured.** A five-node chain at the default timers, the end node restarting after 480 s of uptime, longest outage seen from each distance:

| hops away | before | after |
|---|---|---|
| 1 | 1 s | 1 s |
| 2 | 107 s | 1 s |
| 3 | 107 s | 1 s |
| 4 | 108 s | 33 s |

At uptimes of 30 to 240 s and 1,920 s there was no outage before or after. At 960 s the node four hops away lost 26 s, before and after.

In 1,500 random meshes, those with a pair still cut off a minute after the last change went from 38 to 3 with no packet loss, and from 58 to 9 at 5%.

**What is left.** Each hop still waits out its own 30 s, one after another. That is the design, and it is what the remaining outages far from the restarted node look like, though I did not trace each one.

## Summary of Changes

A number behind the high-water now opens the same watch an implausible one does. It completes the watch only if it is newer than the number that opened it, once 30 s have passed without an advance. Late copies on a working mesh do not get that far, since the next OGM clears the watch.
