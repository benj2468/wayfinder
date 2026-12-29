---
# wf-pttm
title: 'task(ci): measure where ci''s minutes go'
status: todo
type: task
priority: normal
tags:
    - agent::infra
    - area::infra
    - type::test-ci
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

From recent runs of `ci.yml`: time and cache hit rate per job, which jobs run for changes that cannot affect them, and which have failed for a reason other than the change. The result is one bean per finding worth fixing, each with its number.

crew's tool policy refuses `gh run`, although listing runs only reads (infra-engineer's log, 2026-12-28). `gh api repos/benj2468/wayfinder/actions/runs` is a read that policy allows.

Was I.3 of the agent roadmap.
