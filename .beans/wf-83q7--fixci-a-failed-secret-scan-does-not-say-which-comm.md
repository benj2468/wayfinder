---
# wf-83q7
title: 'fix(ci): a failed secret scan does not say which commit it found'
status: completed
type: bug
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:14Z
updated_at: 2026-12-29T20:06:45Z
---

When `secret-scan` finds something, its log says only `leaks found: 4`. `.github/workflows/secret-scan.yml` says "A failure names a commit", and it does not.

The scan of `main` covers every branch, so one branch turns every push to `main` red. On 2026-12-27 it did so from 04:09 to 14:56, on nine pushes, until #619 allowed two public WireGuard test keys. On eight of the nine nothing else had failed, so a real failure on `main` would have looked the same as the rest.

Add `--verbose` to both gitleaks commands, keeping `--redact`. Checked with gitleaks 8.30.1: it then prints the rule, file, line, commit and author, and the secret as `REDACTED`. The log is public, but so are the commits it names.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

Both scans (`secret-scan` in `.github/workflows/ci.yml`, and `.github/workflows/secret-scan.yml`) now print one line per finding: rule, file, line and commit. They do it with a gitleaks report template, `.github/gitleaks-report.tmpl`, and not with `--verbose` as proposed above. `--verbose --redact` hides the secret it matched but prints up to about 20 characters of the text beside it, which held part of a second secret when two were on one line.
