---
# wf-02yw
title: 'chore(issues): decide what GitHub Issues is for after the move to beans'
status: todo
type: task
priority: normal
tags:
    - agent::infra
created_at: 2026-12-16T04:22:06Z
updated_at: 2026-12-31T13:53:58Z
---

Every GitHub issue except the six agent-log issues was copied into `.beans/` as `wf-<number>` and then **deleted** from GitHub on 2026-12-15, so that agents still running the old prompts could not keep picking them up. A JSON export of all of them, taken before the deletion, is kept off-repo (`~/sources/wayfinder-github-issues-export-2026-12-15.json` on the dev box).

What is left to decide:

- [ ] turn Issues off for the repo, or keep it as an inbox for outside reports that Ben triages into beans
- [ ] retire the issue-only labels (priority::*, effort::*, area::*, type::*) that no PR uses
- [ ] move the agent-log issues once crew stops needing them (see wf-qu4r)
