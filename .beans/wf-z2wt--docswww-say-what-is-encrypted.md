---
# wf-z2wt
title: 'docs(www): say what is encrypted and what is not'
status: in-progress
type: task
priority: normal
tags:
    - effort::S
    - agent::marketing
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-w1rg
blocked_by:
    - wf-q8hw
    - wf-t4nl
    - wf-b7rd
---

🤖 Design 70 §6. The website says traffic is not encrypted. Once wf-q8hw is in, say: unicast end to end, broadcast and multicast hop by hop, routing messages signed but readable.

## Progress

**Do not merge before wf-q8hw's board test passes** (a real nRF52840 and a WL55 each relaying an ARP between two encrypted nodes). Merging publishes the site, and design 70 §8 says not to call the mesh encrypted before then. The copy also needs wf-t4nl and wf-b7rd on `main`: none of the three was there when it was written.

Done:

- `www/content.md`: a "Security note" under the Security section. The page had lost its "not encrypted" claim in #669 and said nothing about encryption.
- `README.md`: replaced "payloads are never encrypted by the router".

Checked against the unmerged implementation branches: the key is a top-level `encryption`, `{}` means `strict`, and a `RawL2Egress` node refuses to start in `strict`.

Left:

- The board test above. Then re-check the copy against what merged.
- Screenshots at 1280 px and 390 px for the PR, and a preview with the production CSP.
- `libs/wayfinder-sandbox/src/engine.rs` still says in a doc comment that nothing on a mesh is encrypted. True for the sandbox; not changed.
