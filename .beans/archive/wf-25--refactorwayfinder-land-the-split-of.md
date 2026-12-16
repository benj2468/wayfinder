---
# wf-25
title: 'refactor(wayfinder): land the split of handle_frame_with_metrics (ebd60ce, no MR)'
status: completed
type: task
priority: normal
tags:
    - 'area::routing'
    - 'effort::S'
    - 'type::refactor'
created_at: 2026-09-28T04:40:47Z
updated_at: 2026-11-29T20:37:12Z
---

> Imported from GitLab wf-23, opened 2026-08-27.

## Summary

Step 5 of the simplification pass — splitting `handle_frame_with_metrics` — is
**done and green but never landed**. Commit `ebd60ce`
("refactor(wayfinder): split the receive path out of handle_frame_with_metrics")
sits on branch `worktree-bjc+split-handle-frame`, is not an ancestor of `main`,
and has no MR.

Steps 1–4 all shipped (MRs GitLab !77, GitLab !78, GitLab !79, GitLab !81). This is the last one.

## What the commit does

407 lines become ten methods. The public entry keeps only the `auth_locked`
gate, `account_ingress`, and the demux; the BATMAN arm moves to
`handle_batman_frame` (receive gate → `authenticate_inbound` → engine call →
action dispatch).

The load-bearing decision: `InboundVerdict` **borrows nothing**. Its `NeedCert`
arm names orig + fingerprint and defers building the `CertReq` to
`build_cert_request_frame`, because a verdict holding a frame borrowed from
`tx_buf` would deny that same buffer to the engine's reply on the accept path —
the same decision-only rule `plan_dispatch` follows.

Pure refactor, no behaviour change; workspace was 891/891 green at the time.

## What's needed

- [ ] Rebase `ebd60ce` onto current `main` and re-run the workspace.
- [ ] Open the MR (the `mr` skill).

Low risk, and it closes out the plan rather than leaving a finished piece of
work stranded on a worktree branch where it will rot against `main`.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-06.

**Decay check (2026-09-06): this is no longer a rebase.**

`origin/worktree-bjc+split-handle-frame` (8b5ea6b) is now behind **20 commits on `main` that touch `libs/wayfinder/src/lib.rs`** — including design 09's three auth fixes (6c9d024, 8de4cad, 793a3a5), multi-destination multicast (475256d), the pairwise-tag sub-type fix (8ab9285) and the dedup-poisoning fix (4cc3908). The 407-line `handle_frame_with_metrics` the commit splits has been substantially rewritten underneath it.

Landing `ebd60ce` as-is is not viable; the realistic options are to redo the split fresh against today's `lib.rs`, or to close this and accept that steps 1–4 (GitLab !77, GitLab !78, GitLab !79, GitLab !81) were the deliverable. Worth deciding rather than letting it keep decaying — the cost only rises.

---

_Migrated from GitHub issue [#25](https://github.com/benj2468/wayfinder/issues/25), opened by benj2468._
