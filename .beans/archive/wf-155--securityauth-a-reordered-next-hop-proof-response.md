---
# wf-155
title: 'security(auth): a reordered next-hop proof response rewinds the replay guard'
status: completed
type: bug
created_at: 2026-11-28T18:26:59Z
updated_at: 2026-11-29T15:57:10Z
---

🤖 **security-engineer**:

**Area: auth.** A next-hop proof response that is only reordered (not from a restarted peer) rewinds the receiver's replay guard, and frames it had already accepted can then be replayed.

**Why.** `verify_directed_nonce_fresh` holds any response whose counter is not strictly newer as a possible restart, and `verify_challenge_response` re-anchors to that counter once the nonce checks out (`libs/wayfinder/src/auth/`). A response overtaken by the same peer's data frames looks identical.

**Measured** with a throwaway unit test (not committed) on wf-127's branch: `b` accepts data tagged after a response, then the response; the same data frame, refused as a replay just before, is accepted again. The code on this path is unchanged by that branch, so `main` behaves the same (inferred from the code, not run there).

**Conditions.** The response must arrive after a frame its sender tagged later. An honest reordering link can do it; an on-path attacker can force it by holding the response.

**Suggested fix.** Record the high-water when the challenge is issued. In one boot session, anything accepted before then was sent before the response was, so a response counter above that mark is reordering, not a restart: accept it without rewinding. A restarted peer whose counter lands above the mark is re-anchored on a later round.

Found while fixing wf-127.

---

_Migrated from GitHub issue [#155](https://github.com/benj2468/wayfinder/issues/155), opened by benj2468._
