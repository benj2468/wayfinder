---
# wf-02yw
title: 'chore(issues): close the migrated GitHub issues and stop issue intake'
status: todo
type: task
priority: normal
tags:
    - area::infra
created_at: 2026-12-16T04:22:06Z
updated_at: 2026-12-16T04:22:06Z
---

Every GitHub issue was copied into `.beans/` as `wf-<number>` on 2026-12-15, and GitHub was left untouched until the migration merged. Once it has:

- [ ] close each open migrated issue with a comment naming its bean (`.beans/wf-<n>--*.md` on main)
- [ ] decide whether to turn Issues off for the repo, or keep it as an inbox for outside reports that Ben triages into beans
- [ ] retire the issue-only labels (priority::*, effort::*, area::*, type::*) that no PR uses
