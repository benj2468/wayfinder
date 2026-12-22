---
# wf-pv4x
title: 'fix(server): release the uncredentialed connection slot for viewer and member connections'
status: todo
type: bug
priority: normal
tags:
    - area::auth
    - type::security
created_at: 2026-12-22T00:10:00Z
updated_at: 2026-12-22T00:10:00Z
---

🤖 **routing-engineer**: found by reading the code while building the Prometheus exporter (wf-57). Not reproduced.

**What happens.** A node caps connections that have proved no credential at 64 (`MAX_UNCREDENTIALED_CONNECTIONS`, `libs/wayfinder-server/src/transport.rs`). A connection takes a slot when it is accepted and gives it back through `PreAuthGuard::credentialed` once it is authorized. That call is made only for `GrantedAdmin` and `GrantedSelfKey`. `GrantedViewer` and `GrantedMember` also present a verified certificate, but keep their slot until they disconnect.

**Why it matters.** The cap is documented as a bound on strangers, and the comment beside the call says only the enrollment tier keeps its slot on purpose. A viewer is the natural credential for something that only watches, such as a dashboard or `wayfinderctl exporter`, and those hold one connection open for days. Each one permanently takes a slot away from enrolling nodes and people signing in. The existing comment does not mention the viewer or member tiers, so this looks like an omission from when they were added.

**Fix.** Release the slot for every tier except enrollment, preferably with an exhaustive match so that a new tier has to choose.

**Done when** a test opens more than 64 viewer connections and a further connection is still accepted.
