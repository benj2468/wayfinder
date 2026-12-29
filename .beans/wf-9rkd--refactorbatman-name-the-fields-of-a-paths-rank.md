---
# wf-9rkd
title: 'refactor(batman): name the fields of a path''s rank'
status: completed
type: task
priority: normal
tags:
    - area::routing
    - type::refactor
created_at: 2026-12-29T18:18:00Z
updated_at: 2026-12-29T18:18:00Z
---

Ben, in review of #622: "this is too many variables to return. This needs to change to a struct."

`BatmanEngine::rank` (`libs/batman/src/engine.rs`) returns a bare tuple, six values on `main` and seven with #622, five of them booleans there. Nothing at the call site or in the signature says which is which, and their order decides which route wins.

Return a private struct instead:

- One named, documented field per value, in today's order.
- `#[derive(PartialOrd, Ord)]`, which compares fields from top to bottom, so the choice of route stays the same. The doc comment must say that the field order is the ranking.
- `best_ranked` and `displace_weakest` use it only as a key, so they do not change.

Do it after #622 merges, because that PR changes the same lines.

**Done when** no routing test needs a change, and the STM32WL55 image is no larger (it has a few hundred bytes of its flash budget left).

## Summary of Changes

`rank` returns a private struct, `PathRank`, with the seven values as named and documented fields in the order they had. The derived `Ord` compares them in that order, so the choice of route is the same. No test changed.
