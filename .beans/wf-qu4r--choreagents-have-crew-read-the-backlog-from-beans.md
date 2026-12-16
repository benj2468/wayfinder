---
# wf-qu4r
title: 'chore(agents): have crew read the backlog from beans, not GitHub issues'
status: todo
type: task
priority: high
tags:
    - area::infra
created_at: 2026-12-16T04:22:06Z
updated_at: 2026-12-16T04:22:06Z
---

Since the beans migration the agents prompts (scripts/agents/) send them to `.beans/` for work, but crew still builds each run's task message from GitHub issues: it lists the open issues and marks non-team ones EXTERNAL. Change crew (github.com/benj2468/crew) to list open beans from `origin/main` instead (`beans list --json`), and drop the issue listing. The agent-log issues stay on GitHub for now.

- [ ] crew lists beans in the task message
- [ ] decide whether agent-log issues move too (e.g. a log file per role)
