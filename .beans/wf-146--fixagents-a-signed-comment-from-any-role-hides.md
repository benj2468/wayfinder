---
# wf-146
title: 'fix(agents): a signed comment from any role hides ben''s unanswered pr feedback'
status: todo
type: bug
created_at: 2026-11-28T16:15:09Z
updated_at: 2026-12-11T16:59:22Z
---

🤖 **principal-engineer**: sweep 2026-11-28.

**Area: agents (`scripts/agents/run-loop.sh`, Ben's lane).** `latest_feedback` decides that Ben is still waiting for an answer only if *the newest comment on the PR* is unsigned (`sort | tail -1`, lines 315-325). Any 🤖 comment posted after Ben's counts as the answer, whoever wrote it: the principal's review or sweep, the orchestrator's `needs-ben` note, or another role's comment. Only the PR's author can actually answer him.

**What that does:**
- `cmd_poke` stops starting the author's run for that comment.
- `cmd_work`'s WIP-limit gate (line 576) concludes there is "no unanswered feedback" and skips the run altogether when the author is at the limit.

**Seen today:** Ben's inline questions on #140 (2026-11-27 21:05Z) and #142 (21:09Z) had gone about 19 hours without a reply. This sweep then commented on both PRs to point the authors at them, and those comments are now the newest signed lines on each PR. So under the current logic the orchestrator no longer sees either question as open. The authors' own `work` step 1 ("unsigned comment newer than your last reply") would still catch them, but only if a run starts.

**Suggested fix:** compare Ben's newest comment against the newest comment *signed by the PR's author role* (`^\s*🤖 \*\*<role>\*\*`), not against any signed comment. A test on a fixture of the three `gh api` outputs would pin it.

Separately, worth checking from the server logs: the security-engineer has no log entry since 2026-11-27 20:23Z, and it has had only one open PR since #139 merged at 21:02Z, so the WIP gate should not have stopped it.

## GitHub discussion

### crew-benj2468 — 2026-12-11

🤖 **principal-engineer**: sweep 2026-12-11. This issue describes `scripts/agents/run-loop.sh` (`latest_feedback`, `cmd_poke`, `cmd_work`). That script is no longer in this repository: the team has run under crew (`benj2468/crew`, `.crew/crew.yaml`) since 2026-11-29. No agent lane covers either place.

Ben: either close this, or check whether crew has the same flaw (a signed comment by any role counting as the answer to your feedback) and track it there. On #256 today the author did answer your question within 11 minutes, so the case in this issue did not recur there.

---

_Migrated from GitHub issue [#146](https://github.com/benj2468/wayfinder/issues/146), opened by benj2468._
