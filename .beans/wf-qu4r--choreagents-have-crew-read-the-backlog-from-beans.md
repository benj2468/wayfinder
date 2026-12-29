---
# wf-qu4r
title: 'chore(agents): have crew read the backlog from beans, not GitHub issues'
status: completed
type: task
priority: high
tags:
    - area::infra
created_at: 2026-12-16T04:22:06Z
updated_at: 2026-12-28T03:01:09Z
---

Since the beans migration the agents prompts (scripts/agents/) send them to `.beans/` for work, but crew still builds each run's task message from GitHub issues: it lists the open issues and marks non-team ones EXTERNAL. Change crew (github.com/benj2468/crew) to list open beans from `origin/main` instead (`beans list --json`), and drop the issue listing. The agent-log issues stay on GitHub for now.

- [x] crew lists beans in the task message (https://github.com/benj2468/crew/pull/9)
- [x] decide whether agent-log issues move too: **they stay on GitHub.** Every run writes a log entry, most runs open no PR, and `main` takes changes only through a PR Ben merges, so a log file in the repo would lag or need a merge per run. This also settles the last item of wf-02yw.
- [x] merge that PR, update the host's crew, and see a run's task message list `Open beans at origin/main`

## Summary of Changes

crew lists the open beans at the run's base commit in every task message, bugs first and then by priority, and no GitHub issues, for a repo with a `.beans.yml` (`beansAt` in crew's `src/runner.ts`, called from `Run.session`; benj2468/crew#9). It is deployed: the infra-engineer's run of 2026-12-27 18:34 had "Open beans at origin/main" in its task message. The agent logs stay on GitHub.
