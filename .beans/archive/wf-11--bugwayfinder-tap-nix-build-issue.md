---
# wf-11
title: 'bug(wayfinder-tap): nix build issue'
status: completed
type: task
created_at: 2026-09-28T04:39:35Z
updated_at: 2026-09-28T04:39:41Z
---

> Imported from GitLab wf-9, opened 2026-08-27, closed 2026-08-27.

```
libdbus-1.so.3: cannot open shared object file: No such file or directory
```

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-27.

I think this 3fea27d27e8072b85ad31855baace26ec990fb60 created the issue.

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-27.

reverted commit

---

_Migrated from GitHub issue [#11](https://github.com/benj2468/wayfinder/issues/11), opened by benj2468._
