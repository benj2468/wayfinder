---
# wf-u9dl
title: 'fix(driver): a burst wedges a node on a udp or raw-ip link for good'
status: completed
type: bug
priority: critical
tags:
    - 'area::driver'
created_at: 2026-12-22T04:05:00Z
updated_at: 2026-12-22T04:05:00Z
---

Found by reading the host driver, then reproduced on the real `wayfinder-tap` binary.

**What happened.** `build_udp_link` and `build_raw_ip_link` put a task and a `UnixDatagram` pair between the socket and the router. The task awaited each hand-over to the router, and the router awaits each send on its only loop. Once both directions' buffers were full, each waited for the other and nothing could move again: no routing, no OGMs, and a process that looks healthy to systemd. 3,000 broadcasts sent back to back did it on a debug build. Bursts of 20 and 100, and 3,000 sent 1 ms apart, did not.

The same task had a second fault. While a peer was down, each OGM drew an ICMP port-unreachable, and `Ok(..) = udp_socket.recv(..)` switched the receive arm off until this node next sent. A peer that came back went unheard until then, which is up to one OGM interval.

The raw-IP bridge also read into a buffer with no room for the IP header, so it cut the last 20 bytes off a frame of the maximum size.

## Summary of Changes

Both links own their socket directly, with no task or queue in between, so a receive backlog overflows in the kernel instead of blocking a send. The UDP link reads past `ECONNREFUSED` and repeats the send it displaced. The raw-IP link reads into a buffer that fits the header too.
