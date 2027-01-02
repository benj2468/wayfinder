---
# wf-fxdo
title: 'feat(hil): deploy the build under test to a [[host]] (design 49)'
status: todo
type: feature
priority: normal
tags:
    - area::infra
created_at: 2026-12-16T09:39:10Z
updated_at: 2026-12-16T09:39:10Z
---

Design 49 (docs/design/49-hil-host-deploy.md, merged in #331) in its two phases (§7):

1. **hil deploy and the gate.** The host's forced command nix/machines/hil-rig/dut/hil-deploy-gate with its host tests; then deploy.rs's plan, ssh argv and §3.5 classification, the `hil deploy [--restore]` subcommand, and the build-checking host attach helper (§10's phase-1 tests).
2. **Into the job.** archive.nix's dutBinary input (and nix/default.nix, Ben's), hil-run.nix steps 1, 4 and 6, hil-job-launch's check, the defaultFilter change, hil-rig-secrets.sh --dut-key. Then Ben's HIL run on the NanoPi (§10 phase 2).

Done when every_host_runs_the_build_in_this_tree is back in the rig's default filter and passes on the NanoPi.
