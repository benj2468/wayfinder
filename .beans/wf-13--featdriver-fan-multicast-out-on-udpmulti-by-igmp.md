---
# wf-13
title: 'feat(driver): fan multicast out on UdpMulti by IGMP membership, not to every learned peer'
status: draft
type: feature
priority: low
tags:
    - 'area::driver'
    - 'effort::L'
    - needs-design
created_at: 2026-09-28T04:39:48Z
updated_at: 2026-10-18T23:21:09Z
---

> Imported from GitLab wf-11, opened 2026-08-27.

I am concerned that the UDP link doesn’t properly do multicast… for the link that doesn’t have a multicast address, we should instead look at the IGMP table to identify the nodes that we need to send it to, not just fan out.

I think what we really need here is access within the links to the IGMP tables and more router state so that they can make more informed decisions if they need to perform routing of their own.

## GitHub discussion

### benj2468 — 2026-10-18

Retitled: `UdpMultiLink` exists now (`libs/wayfinder-driver/src/net.rs:150`), so the original title no longer described the request. What still stands is the body's point: with no `discovery_addr`, a multicast frame goes to every learned peer and never consults the IGMP snooper (`libs/wayfinder-driver/src/snoop.rs`). Value is low until a hub has many spokes.

---

_Migrated from GitHub issue [#13](https://github.com/benj2468/wayfinder/issues/13), opened by benj2468._
