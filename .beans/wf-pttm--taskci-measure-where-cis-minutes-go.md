---
# wf-pttm
title: 'task(ci): measure where ci''s minutes go'
status: completed
type: task
priority: normal
tags:
    - agent::infra
    - area::infra
    - type::test-ci
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-29T01:04:37Z
---

From recent runs of `ci.yml`: time and cache hit rate per job, which jobs run for changes that cannot affect them, and which have failed for a reason other than the change. The result is one bean per finding worth fixing, each with its number.

crew's tool policy refuses `gh run`, although listing runs only reads (infra-engineer's log, 2026-12-28). `gh api repos/benj2468/wayfinder/actions/runs` is a read that policy allows.

Was I.3 of the agent roadmap.

## Summary of Changes

Measured the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC (241 for PRs, one of them cancelled before any job started, and 59 for pushes to `main`), from the run, job and step times in GitHub's API, plus the logs of 16 of the 23 failed jobs (not read: six more `secret-scan` failures and one board over its footprint budget). Job-minutes are the sum of every job's run time; cancelled jobs count for the time they ran.

**Where the minutes go.** A PR run used 33 job-minutes on average, a push to `main` 67. Together, 11,831 in 4.2 days.

| Job | PR runs, min | share | median | `main`, min | Skipped by `ci-cached.sh` |
| --- | ---: | ---: | ---: | ---: | --- |
| `test-python` | 2,116 | 27% | 12.0 | 649 | 25% |
| `test-rust` | 1,229 | 16% | 5.7 | 330 | never |
| `build-static` (aarch64) | 858 | 11% | 4.2 | 218 | never |
| `build-sandbox-wasm` | 643 | 8% | 2.8 | 164 | 26 of 60 sampled |
| `build-web` | 462 | 6% | 0.7 | 119 | 51% |
| `build-static` (x86_64) | 454 | 6% | 1.9 | 109 | never |
| `build-xtensa` (both) | 494 | 6% | 0.3 | 79 | 51% |
| `build` | 361 | 5% | 1.6 | 91 | never |
| `build-stack-budget` | 338 | 4% | 1.7 | 86 | 50% per board |
| `build-embedded` | 299 | 4% | 1.0 | 73 | 50% per board |
| `deploy` | | | 14.1 | 745 | never |
| `build-nixos-tests` | | | 8.4 | 495 | Nix cache |
| `lint-nix` | 137 | 2% | 0.6 (8.2 on `main`) | 464 | Nix cache |

sccache answered 95% and 97% of `test-rust`'s compiles in the two logs read. Jobs waited a median of 7 s for a runner, so a lack of runners is not what makes CI slow.

**Worth fixing**, one bean each:

- wf-ws10: aarch64 recompiles its dependencies in every run (about 2 minutes a run).
- wf-6bdz: Markdown-only PRs build everything (14% of PR minutes).
- wf-pbnl: `build-static`, `test-rust` and `build` never skip (15%, about half of it shared with wf-6bdz).
- wf-km4h: the sandbox job sets up its whole shell before it asks whether to skip (2.5 minutes a skipped run).
- wf-fbo2: `test-python` runs in one process and decides how long a PR waits (13.1 minutes, 6.7 without it).
- wf-nwbb: files no crate reads rebuild the Nix packages on `main` (4 of 56 pushes).

**Failures not caused by the change:**

- wf-83q7: one branch's secret-scan match kept `main` red for 11 hours, and the log did not say where the match was.
- wf-h6dz: two deploys were lost to a 503 on the binstall script.
- Not worth a bean: three jobs failed once each on a download (Nix's installer, Docker Hub, a git fetch from GitHub). `both_revocations_cross_a_ble_hop_with_lazy_certificates` failed twice because it counted on a fast machine, and #603 has fixed it. #574 and #576 passed alone and broke `main` together, for 17 minutes until #577.

The other 749 PR minutes that led nowhere were runs cancelled by a newer push, which is what the workflow intends.
