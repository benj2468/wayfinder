---
# wf-uig8
title: 'feat(driver): cap how many frames of each class wait in a link''s socket'
status: todo
type: feature
priority: normal
tags:
    - area::driver
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T21:30:00Z
parent: wf-wa92
---

Step 2 of design 72 (§3.3), needs step 1.

**First, measure, before any cap is built.** Send 1,300-byte frames at twice the link's rate for 30 s, without caps, over UDP and raw L2 on Ethernet, Wi-Fi and `veth`, and over the tailnet. A carrier passes if the median of `SIOCOUTQ` is at least 175,000 bytes (76 frames) and under 1% of the accepted frames are dropped below the socket (queue and device drop counters). Write the result into §3.3. A plain `tun` device already failed: 0 bytes after every send. Wi-Fi needs real radios (Ben or the hardware rig) and counts as failed until then. If neither Ethernet nor Wi-Fi passes, do not build `queued()`, only the rate.

**Then build:** `tx_rate_kbit` for each link, from which the driver computes what waits (its documentation says to set it for the longest path in use, since relays on one channel share it: §4); `LinkT::queued()`, if it passed, answered by the UDP and raw L2 links through `SIOCOUTQ`; `LinkT::copies()`, since a hub link sends a flood once to each peer and the caps count datagrams; the record of what each class has waiting; and the `closed` interfaces passed to `plan_dispatch`, so that a refused frame is voided and never charged to the neighbour.

The test's shaped link must hold frames instead of dropping them: `tc tbf` with a `limit` larger than the socket buffer, not a short `latency`. Assert that `SIOCOUTQ` rises before asserting anything about the caps.

Done when a NixOS or namespace test with that link, and one over a tunnel with a rate set, show commands arriving while a bulk stream overloads it, and when TCP through a relay is within 5% of `main`.
