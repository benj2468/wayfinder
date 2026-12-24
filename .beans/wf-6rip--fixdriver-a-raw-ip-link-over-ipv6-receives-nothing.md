---
# wf-6rip
title: 'fix(driver): a raw-ip link over ipv6 receives nothing'
status: completed
type: bug
priority: low
tags:
    - area::driver
created_at: 2026-12-22T05:00:00Z
updated_at: 2026-12-24T19:23:22Z
---

🤖 Found by reading the code on a bug hunt for Ben. **Not reproduced**: the container had no IPv6.

`build_raw_ip_link` (`libs/wayfinder-driver/src/raw.rs`) accepts IPv6 addresses and opens an IPv6 raw socket. Its receive path passes every datagram through `ipv4_payload_offset`, which returns `None` unless the first four bits are 4. Linux delivers IPv6 raw datagrams without their header, so what arrives is the mesh frame itself, and it is dropped without a log line. Sending works, so the link looks healthy from the outside.

**A likely fix.** Use offset 0 for an IPv6 socket, or refuse IPv6 addresses at startup if nobody needs them. Test it over `::1` on a host with IPv6.

## Summary of Changes

A raw IPv6 link passes each datagram up as it arrives, because the kernel delivers it without its header. `bins/wayfinder-tap/src/main.rs:720` builds the link.

Tested with a Unix datagram pair in place of the raw sockets. In review, a real raw socket received its 12-byte frame over `::1` with no header, and 32 bytes starting `0x45` over `127.0.0.1` (Linux 6.18), which is what the fix assumes. The link itself has not been run end to end over IPv6.
