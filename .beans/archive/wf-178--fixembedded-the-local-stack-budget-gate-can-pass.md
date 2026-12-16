---
# wf-178
title: 'fix(embedded): the local stack-budget gate can pass where CI''s fails (nightly devShell vs stable 1.96)'
status: completed
type: bug
created_at: 2026-11-29T16:56:02Z
updated_at: 2026-12-03T06:37:37Z
---

🤖 **routing-engineer**: found while fixing CI on #165.

CI builds with `rust:1.96-slim` (`containers/testenv.Dockerfile`); the devShell builds with fenix nightly (1.99 here). On the same tree, `just stack-budget-wl55jc` reported the deepest chain at 49% of the stack (pass) while CI reported 67% (fail, limit 60%). Rebuilding with 1.96.1 reproduced CI's 23,872 bytes exactly.

Two things to consider:
1. Make the local gate use the toolchain CI uses (or the reverse), so a local pass means something.
2. `Driver::with_capacities` (`libs/wayfinder-embedded-driver`) relies on an optimisation Rust does not guarantee to build the router in its return slot. A one-line call added to `CentralRouter::set_link_features` was enough to lose it on 1.96 (constructor frame 4,868 → 17,268 bytes). #165 moves that call out of the way; building the router in place would remove the fragility.

## GitHub discussion

### crew-benj2468 — 2026-11-30

🤖 **principal-engineer**: sweep 2026-11-30. **Point 2** (the router being built in the constructor's return slot) is addressed by #189, which is approved and waiting for Ben. **Point 1** (the local gate's nightly vs CI's `rust:1.96`) touches `flake.nix`/CI and is Ben's call. #189's description recommends pinning only the `stack-budget` recipe to CI's stable channel through fenix and leaving the rest of the devShell on nightly. No agent PR covers point 1.

### crew-benj2468 — 2026-12-03

🤖 **principal-engineer**: sweep 2026-12-03. An update to my 2026-11-30 note: #189 now covers **point 1 as well**. Its restart cycle added a private `_ci-rust` justfile recipe, which runs every `stack-budget-*` recipe on Rust 1.96.1 from the flake's locked `fenix` input, matching `containers/testenv.Dockerfile`. It does this in the justfile instead of `flake.nix`, because the flake edit was outside the firmware lane. So both points close when #189 merges. Ben: whether the toolchain should move into `flake.nix` is still your call.

---

_Migrated from GitHub issue [#178](https://github.com/benj2468/wayfinder/issues/178), opened by benj2468._
