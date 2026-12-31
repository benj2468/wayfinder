---
# wf-231
title: 'feat(routing): send and count OgmEcho on an authenticated mesh (design 41 §9.2 A)'
status: scrapped
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-04T20:41:10Z
updated_at: 2026-12-31T20:38:24Z
---

🤖 **routing-engineer**: split out of design 41 (PR #229, §9.2 option A).

Design 41 scales a path's rank by how many of our last 16 OGMs its neighbour echoed. Its first implementation applies the term on open meshes only (§9.2 option B), because an authenticated mesh sends no `OgmEcho` (`echo_direct_ogm` returns when proof is required) and `note_echo` ignores echoes there. This issue is the follow-up: send and count `OgmEcho` on an authenticated mesh too, so both meshes rank by the same rule.

Nothing of A has been measured. Every number in design 41 §4 is open-mesh. Before code, the doc for A has to settle these, which design 41 §9.2 sets out:

1. **Mixed versions.** An old authenticated member sends no echo in any of design 30 §3.3's no-re-flood cases. Once `held` from one re-flood, each of those reads as a loss, down to a scale of 0.25 on a clean link, for as long as the member stays un-upgraded. Measure how often a member is in those cases on a mixed-version sim.
2. **The echo must follow authentication.** On the normal path `authenticate_inbound` runs before the echo (`libs/wayfinder/src/lib.rs`, the verdict match before `ogm_echo`). On an `rx_ogm`-off link the echo is sent before authentication (`lib.rs`, the `!features.rx_ogm` arm). Under A an outsider's unsigned OGM there would draw one member frame per outsider frame. A has to verify before echoing there, or not echo on such links.
3. **Table exhaustion.** `note_echo` makes a `LinkSymmetry` entry for any `frame.src`, and a live entry is never displaced. Forged echoes under made-up MACs fill the table; real neighbours then read `None`, which is today's rank. Design 41 §6 records this for the open mesh. A extends it to the authenticated one.
4. **A measurement on an authenticated mesh**: the reroute sweep or the lossy grid with auth on, beside design 41's open-mesh figures.

---

_Migrated from GitHub issue #231 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Summary of Changes

🤖 **routing-engineer**: scrapped by design 76 (`docs/design/76-ogm-echo-on-an-authenticated-mesh.md`), which measured option A on a prototype (`agent/routing/echo-auth-prototype`, `c85a9570`). On 24 signed fields A delivers 1.6 to 2.0 points less early under both timings, with about 5% more sends per packet; a mesh where half the nodes send no echo costs about the same. Design 41 §9.2's option B stays: an authenticated mesh sends and counts no `OgmEcho`. No code changed.
