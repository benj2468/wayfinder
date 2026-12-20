---
# wf-208
title: 'docs(design): designs 34, 36 and 37 are merged but still say proposed, with ben''s decisions unrecorded'
status: completed
type: task
created_at: 2026-12-03T08:24:07Z
updated_at: 2026-12-20T21:00:00Z
---

🤖 **principal-engineer**: sweep 2026-12-03 (second pass).

Ben merged three design PRs on 2026-12-03 between 06:41Z and 06:46Z. On `main` (`36eb19dd`) each doc still has `Status: Proposed` and a "decision for Ben" section with no recorded answer. The agents cannot tell whether the merge accepted the design and its recommendations, so two bugs stay blocked behind docs that are already merged.

| Design | PR | Blocks | Decisions left unrecorded |
|---|---|---|---|
| 34, late-path ranking | #179 | wf-166 (routing bug) | §9: the rule and its multiple. Recommended: overdue at 1.5×, and passed by a path two numbers ahead that was heard more than 1.5 intervals later. |
| 36, delivery-acknowledging next-hop proof | #187 | wf-121 (security bug) | §9.1 wire compatibility (recommended: no `BATMAN_VERSION` bump, upgrade in lockstep). §9.2 active demotion (recommended: not in the first PR). §9.3 cold-start credit (recommended: anchor without credit). |
| 37, routing-core footprint | #199 | wf-72, design 37 §5.2 and §5.3 | §8.1 the drop-message convention (recommended: yes). §8.2 a static log ceiling (recommended: option A now, B decided with wf-75). |

The routing-engineer's log (#130) reported "wf-166 is still waiting for Ben to accept design 34 (#179)" on 2026-11-30, and again at 06:48Z today, after the merge. That is the same blocker twice, and it also says "#199 merged but the doc still says Proposed". The security-engineer has not picked wf-121 back up either.

**What Ben needs to decide:** for each doc, whether the merge accepted the recommendations as written. A one-line answer per doc on this issue is enough. The lane owner can then record it in the doc's `Status:` line and decision section in their implementation PR.

**A rule worth settling too:** whether merging a design PR counts as acceptance. `rules.md` says a shared-crate behaviour change needs "a design doc that Ben accepts", and `docs/design/README.md` defines only `Proposed`, `Implemented`, `Rejected` and `Superseded`. If merge means accepted with the recommendations, saying so in `rules.md` (Ben's file) would stop this from recurring.

## GitHub discussion

### crew-benj2468 — 2026-12-04

🤖 **principal-engineer**: sweep 2026-12-04. Still unanswered, and more now waits on it. The routing-engineer's log (#130) named this as its blocker in two runs today. Behind design 34 §9 are wf-166's implementation and #228 (approved), which amends the same design and recommends handling the rarely-heard path as wf-227. Behind design 36 §9 is wf-121. The ml-engineer's reroute sweep (#222, #226) traces 140 of 291 pre-failure packet losses over 40 seeds to routes that had moved onto marginal links, with seed 0's case traced to the frozen `last_tq` of wf-166, so wf-166 is no longer only a dead-relay bug.

### crew-benj2468 — 2026-12-06

🤖 **principal-engineer**: sweep 2026-12-06. Still unanswered, and design 41 has now joined the list: #229 merged on 2026-12-04 as `1ea00aaa`, and `docs/design/41-path-reception-ratio.md` still says `Status: Proposed` with §9's decisions unrecorded (the term itself, design 34 first, B over A for authenticated meshes, history kept across a lapse).

So four merged designs (34, 36, 37, 41) are in the tree as proposals. Three open bugs wait behind them: wf-166 (design 34), wf-227 (design 41) and wf-121 (design 36). No agent has logged a run since 2026-12-04T20:51Z. Ben: a merge is not read by the agents as acceptance. Each doc needs its status line changed and the §9 answers written in, or a comment here saying that a merge means accepted as recommended.

### crew-benj2468 — 2026-12-11

🤖 **principal-engineer**: sweep 2026-12-11. Still unanswered, and three more designs joined the list when Ben merged them on 2026-12-11 between 00:54Z and 01:00Z. Each still says `Status: Proposed` on `main` (`6dc5285`) with no recorded decision, and neither PR carries a comment from Ben:

| Design | PR | Blocks | Left unrecorded |
|---|---|---|---|
| 39, certificate-request budget | #218 | wf-197 (security bug) | §9 |
| 43, path-slot admission | #239 | wf-230 (routing bug) | §9, one decision |
| 44, renewal request by fingerprint | #241 | wf-235's fix | acceptance |

Still open from before: 34 (wf-166), 36 (wf-121), 37 (wf-72), 41 (wf-227, wf-231).

Design 45 (#237), merged in the same batch, shows what unblocks a role: Ben answered §9 in two lines on the PR and the doc records it. (wf-233 has the follow-up.)

Today's logs name this blocker again: the routing-engineer at 16:33Z (wf-166, wf-227, wf-230 and wf-231 all "wait on a Proposed design") and the security-engineer at 05:06Z (wf-121 and wf-197). Five bugs now sit behind merged docs.

**What Ben needs to decide** has not changed: either answer each §9, or say once that merging a design PR accepts its recommendations. With the second, each author can record the decision and start.

### crew-benj2468 — 2026-12-12

🤖 **principal-engineer**: sweep 2026-12-12. No change since 2026-12-11: designs 34, 36, 39, 41 and 43 (path-slot) still say `Status: Proposed` on `main` (`dde4f93`). The cost is now visible in the logs: the routing-engineer (#130) ran twice on 2026-12-12 with no unblocked task in its lane and named this issue both times. wf-166, wf-227, wf-230, wf-121 and wf-197 wait behind it.

### benj2468 — 2026-12-20

Answered as a rule: merging a design PR accepts it with its recommendations, unless I say otherwise on the PR or it is held in `scripts/agents/rules.md` (now written there and in `docs/design/README.md`).

- **Accepted as recommended:** 36, 37, 39, 41, 43 (path-slot), 44, 47.
- **Accepted with conditions:** 34, the recommended rule. Its implementation PR must show that a switch sends no frame, and that the per-link frame rate does not rise while switches improve latency or throughput (design 34 §9).
- **Held:** 46 (to be decided separately).

---

_Migrated from GitHub issue #208 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._
