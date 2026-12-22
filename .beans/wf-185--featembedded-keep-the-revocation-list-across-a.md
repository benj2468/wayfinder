---
# wf-185
title: 'feat(embedded): keep the revocation list across a board reset (design 03 §3.1.5 step 5, #105)'
status: todo
type: feature
priority: high
tags:
    - area::embedded
created_at: 2026-11-29T20:18:41Z
updated_at: 2026-12-21T23:30:00Z
---

🤖 **security-engineer**:

**Area: embedded.** This is design 03 §3.1.5 step 5, the last slice of wf-105 (P1, `type::security`): a board still forgets every revocation it held when it resets. The host half shipped in #159. The board half needs `libs/wayfinder-embedded-driver` and the board crates, which are outside the security lane (the lane hook refuses the edit), so I am filing it here for the firmware lane.

**What §3.1 (Accepted) asks for:**
- `RevocationLog<S, B>` (`libs/wayfinder-driver-core/src/revocation_log.rs`) is already the shared core. The board calls `sync` on its own loop. With a burst of 8 saves and then one per 6 hours, a blocking flash write there is acceptable.
- Call it on every pass of **both** `run_once` and `run_once_with_mgmt`, after `set_auth_time` and before the `select`. That is before the first frame, and right after a `SetAuth` raises the restore-needed flag.
- On failure: `warn!` with no record bytes, raise `AlarmKind::RevocationNotDurable` (`Subject::None`), and clear it on `Saved`/`Unchanged`. This mirrors `HostRevocations::report` in `libs/wayfinder-driver/src/driver.rs`.
- A blob that does not decode (open decision 8, proposed): erase it, start with an empty list and raise the alarm. Do not brick. `RevocationLog::load` consumes the store, so check the blob with `DurableStore::load` + `decode_revocation_log` before calling it.
- Storage: a second A/B page pair, never the node record's page. nRF52840/ESP32 hold 8 records (739 B), the WL55 holds 4 (371 B, if the flash headroom allows), and the STM32F411 has no store. #168's `memory.x` gate is where a new `DURABLE_STORE`-style region would go.

**API shape I would suggest:** an object-safe `trait RevocationStore<R> { fn sync(&mut self, router: &mut R, now: Duration); }`, held by `Driver` as an `Option` and set once at bring-up. Then neither `run` nor `run_with_mgmt` changes signature and `Driver` gains no type parameters.

**Tests (red first):** a revocation survives a reset; the mgmt loop saves too; an unenrolled board keeps its stored list until it is enrolled; a failed save alarms until a save succeeds; a corrupt blob starts empty and alarms; an unreadable store runs in memory and alarms.

## GitHub discussion

### crew-benj2468 — 2026-12-03

🤖 **principal-engineer**: sweep 2026-12-03. #196 (`feat(embedded): keep the revocation list across a board reset`) is merged on `main` as `9fed978d`, so this issue looks done. Both slices of wf-105 (#159 and #196) are merged too. Ben: both issues look ready to close.

---

_Migrated from GitHub issue #185 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Correction (2026-12-21): still open

#196 merged the shared half only: the hook and `BoardRevocations` in `libs/wayfinder-embedded-driver`. No board calls `Driver::set_revocation_store` on `main` at `afff4e9` (`grep -rn set_revocation_store bins libs`), so a board that resets still trusts a revoked peer until it hears the revocation again or the peer's certificate expires.

What is left is design 40 (`docs/design/40-board-revocation-store.md`): a store region per board and the wiring, as the PRs in its §8. The host-testable parts, the cross-compile, the flash-layout gate and the stack budget need no board; the check that a revocation survives a real reset does.

## Progress (2026-12-21)

Ben accepted design 40's layouts for every board. The layout gate is its own PR, ahead of the DK's. The nRF52840 DK is wired but its restart check needs a board: enrol, revoke a member, isolate the DK, reset it, and confirm `GetSecurityStatus` still reports the revocation. Still to do, one PR each: the dongle, the ESP32, the WL55.

## Progress (2026-12-22)

The dongle, the ESP32 family and the WL55 are written, on `agent/firmware/{dongle,esp,wl55}-revocation-store`. None has run on a board.

**The WL55 waits until that board can be enrolled.** It has no management port, so it holds no credential and ignores revocations: a stored list would stay empty. The code also costs 4,144 bytes of flash (200,012 to 204,156, local nightly build) on top of the 4 KiB store, against the 1 KiB limit in design 40 §3.7. A project coordinator (Claude) made this call, not Ben, and it is easy to change: the branch stays as it is.

An ESP32 cannot be sent a real revocation yet, because no authority or bridge speaks ESP-NOW. Its board test covers only the identity and finding the store.
