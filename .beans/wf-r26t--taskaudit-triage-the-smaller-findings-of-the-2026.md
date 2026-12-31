---
# wf-r26t
title: 'task(audit): triage the smaller findings of the 2026-12-23 audit'
status: todo
type: task
priority: low
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing tests here: an item gets its own when it is split out.

Split out whichever are worth doing; scrap the rest.

- [x] **Login timing** (`libs/wayfinder-server/src/users/store.rs:580`): a locked or disabled account is refused without the Argon2 work an unknown name gets, so timing shows which accounts exist. `failed_attempts` also stays at the threshold after a lock expires, so one wrong guess locks it again.
- [x] **Overlapping polls** (`bins/wayfinder-web/src/components/dashboard.rs:164`): a poll slower than 1 s overlaps the next, which duplicates log lines. An in-flight flag fixes it.
- [x] **Port probing** (`request_enrollment` in `bins/wayfinder-web/src/api.rs`): a viewer can make the dashboard host connect to any address and read from the error whether the port is open. Require `can_administer()`.
- [x] **Self path** (`libs/batman/src/engine.rs:1570`): an OGM whose link source is our own MAC is learned as a path through ourselves. `handle_keepalive` has the check.
- [x] **Ping loss** (`libs/wayfinder/src/ping.rs:552`): with more than 16 probes in flight, the oldest is counted lost before its reply can arrive.
- [x] **Revocation purge** (`settle_auth_changes` in `libs/wayfinder/src/lib.rs`): the over-the-air path does not drop the revoked node's link-quality rows. Call `purge_revoked`.
- [x] **Unpinned CI code** (`.github/`): `cachix/install-nix-action@v31`, the docker actions and `wrangler@4` run by movable tag in jobs that hold publishing secrets. The images those jobs pull by tag are wf-ppn5.
- [ ] **`just ci` gap** (`justfile`, `test-workspace`): it omits CI's `-p wayfinder-server --features embedded` run.
- [ ] **Dead script**: `scripts/ci-nix-record-built.sh` has no reference in the tree.
- [x] **Dead enum**: `rylr998::EmcCertificationMode` is used nowhere.
