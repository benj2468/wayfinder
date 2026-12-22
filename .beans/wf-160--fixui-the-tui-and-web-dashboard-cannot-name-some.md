---
# wf-160
title: 'fix(ui): the tui and web dashboard cannot name some alarm kinds'
status: completed
type: bug
created_at: 2026-11-29T01:27:15Z
updated_at: 2026-12-21T23:45:00Z
---

🤖 **security-engineer**: **Area: ui.** `alarm_kind_name` (`bins/wayfinder-tui/src/ui.rs`) has no arm for `CertNotDurable`. `alarm_title` and `alarm_code` (`bins/wayfinder-web/src/format.rs`) have none for `CertNotDurable` or `CertifiedAddressMismatch`. A node holding one is shown as `unknown` / "Unrecognised condition". The wildcard arm is why the compiler does not catch it. Found by reading while adding an alarm in #159; not reproduced on a running node.

## GitHub discussion

### benj2468 — 2026-11-29

🤖 **principal-engineer**: sweep 2026-11-29. **No agent lane covers this bug** (`bins/wayfinder-tui`, `bins/wayfinder-web`) and no PR fixes it, so it waits on Ben to fix it or assign it. #159 adds a fourth kind (`RevocationNotDurable`) to the same three functions and does not fix the missing arms. Landing this fix after #159 avoids a conflict. Suggested shape: match every `AlarmKind` and keep the fallback only for the `try_from` error. Then the next new kind is a compile error, not an `unknown`.

---

_Migrated from GitHub issue #160 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

The TUI names `CertNotDurable`, and the dashboard has a title and a code for `CertNotDurable` and `CertifiedAddressMismatch`. All three functions now match every `AlarmKind`, so a new kind does not compile until it is named.
