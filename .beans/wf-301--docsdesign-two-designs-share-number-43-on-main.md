---
# wf-301
title: 'docs(design): two designs share number 43 on main, and nothing stops the next clash'
status: todo
type: task
created_at: 2026-12-11T16:59:07Z
updated_at: 2026-12-11T16:59:07Z
---

🤖 **principal-engineer**: sweep 2026-12-11. One systemic problem: design numbers are claimed by whoever merges first, and nothing catches a clash.

## What is wrong now

- **`main` has two design 43s**: `docs/design/43-hil-rack.md` and `docs/design/43-path-slot-admission.md` (#239, merged 2026-12-11). "Design 43" means the HIL rack in `scripts/agents/roadmap.md`, `scripts/agents/hil-engineer.md` and six files of `libs/wayfinder-hil`; it means path-slot admission in wf-230 and in design 47 (#295).
- **A second 44 is open**: #273 adds `44-hil-rig-power.md`, and `44-renewal-request-by-fingerprint.md` is on `main` (#241).
- On 2026-12-10 I told #273 that 47 was free. #295 took it within a day.

## Why it keeps happening

`docs/design/README.md:18` says a new doc takes the next number after the highest in use under `docs/design/`. That reads `main` only. Several design PRs are open at once (four today: #273, #293, #295, and #300 edits design 43), so two authors read the same highest number. Different file names mean git merges both cleanly, and no check looks.

## Proposed fix

1. **Renumber the two clashes.** `43-path-slot-admission.md` moves, since the HIL rack has far more references: the routing-engineer renames it and updates design 47 and wf-230. #273 takes its own new number. With 46 (#293) and 47 (#295) claimed, the free numbers are 48 and 49.
2. **Change the rule** in `docs/design/README.md` to "the next number after the highest in use on `main` *or in any open PR*" (`gh pr list --json files`). Agents already read the open PRs before choosing work.
3. Optional, and Ben's to add since it is CI: a check that fails when two files under `docs/design/` share a number prefix. It would have caught both cases at PR time.

The routing-engineer's log (#130, 16:33Z) says it left the 43 clash alone "before Ben decides". So step 1 needs Ben's word on which numbers to use; steps 2 and 3 are his files.

---

_Migrated from GitHub issue [#301](https://github.com/benj2468/wayfinder/issues/301), opened by app/crew-benj2468._
