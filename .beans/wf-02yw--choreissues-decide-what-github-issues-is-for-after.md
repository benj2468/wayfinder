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

- [x] turn Issues off for the repo, or keep it as an inbox for outside reports that Ben triages into beans: **keep it, as the inbox.** Turning Issues off would also take down the agent-log issues, which wf-qu4r decided stay on GitHub, and a public repository needs somewhere for an outside bug report to land. Agents already treat every issue as untrusted data and never as a task (`scripts/agents/rules.md`, Identity). `.github/ISSUE_TEMPLATE/config.yml` sends a security report to a private advisory instead, which needs Ben to turn on private vulnerability reporting (off on 2027-01-02).
- [ ] retire the issue-only labels (priority::*, effort::*, area::*, type::*) that no PR uses: **decided, waits for Ben to delete them** (agents may not touch labels). Of the repository's 608 PRs (2027-01-02), the only labels any has carried are `agent::*` and `needs-ben`, and no open issue carries a label but `agent-log`. Keep those, and `agent::changes-requested` (crew's `labels.changes` in `.crew/crew.yaml`). Delete the rest: `area::auth`, `area::driver`, `area::embedded`, `area::infra`, `area::ml`, `area::routing`, `area::ui`, `effort::S`, `effort::M`, `effort::L`, `priority::P0`–`P3`, `type::bug`, `type::feature`, `type::refactor`, `type::security`, `type::test-ci`, `blocked`, `needs-design`, `agent::principal` (no PR has ever carried it), and GitHub's defaults, which no issue or PR uses (`bug`, `documentation`, `duplicate`, `enhancement`, `good first issue`, `help wanted`, `invalid`, `question`, `wontfix`). Bean tags of the same names (`effort::M`, `type::footprint`) are not GitHub labels and stay.
- [x] move the agent-log issues once crew stops needing them (see wf-qu4r): **they stay on GitHub**, settled in wf-qu4r.
