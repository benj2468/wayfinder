---
# wf-j8w9
title: 'fix(nix): the headscale api key''s daily renewal timer never runs its service'
status: completed
type: bug
priority: high
tags:
    - area::infra
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:21:48Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing test yet: it needs the NixOS VM test, and `known_bug` marks only Rust and Python tests. The fix changes that test's `restart` to `start`, which fails today by this reading.

**Where.** `nix/modules/wayfinder-headscale.nix:477`.

`wayfinder-headscale-apikey` is a oneshot with `RemainAfterExit = true`, so after boot it stays active, and a timer does nothing for a unit that is already active (`systemd.timer(5)`). With no reboot in the last month of the key's life, it expires and VPN enrollment fails. A key revoked in Headplane is not replaced either.

`nix/tests/ca-provider.nix:338` uses `systemctl restart`, which hides this.

**Smallest fix.** Remove `RemainAfterExit`, and have the test use `systemctl start`. Check what a `wayfinder.service` restart then does, since the script itself calls `try-restart` on it.

## Summary of Changes

The timer now starts a small unit that restarts `wayfinder-headscale-apikey`, which keeps `RemainAfterExit`: without it, every node restart would run the key check first. The script restarts the node with `--no-block`, since the node is ordered after the script and waiting for it would hang. The `ca-provider` test renews a due key through the timer's unit with the node running.
