---
# wf-j8et
title: 'fix(storage): sync the directory after FileStore renames, so a saved revocation survives a power cut'
status: completed
type: bug
priority: normal
tags:
    - type::security
    - area::infra
created_at: 2026-12-23T17:57:58Z
updated_at: 2026-12-24T19:23:22Z
---

`FileStore::save` (`libs/wayfinder-storage/src/file.rs`, `save_via_tmp`) syncs the temporary file and renames it, but never syncs the parent directory. Its doc comment accepts this: a power cut just after a save can lose the rename and bring the previous blob back.

What that costs, from reading the code (not reproduced; a test would need a filesystem that drops unsynced metadata):

- The host's revocation list is saved through it (`libs/wayfinder-driver/src/driver.rs`, `set_revocation_backend(HostStore(Box::new(FileStore::new(..))))`). A node that loses its newest revocation trusts the revoked member again after the reboot, until a neighbour floods the record to it.
- `wayfinder-tap`'s boot counter needed the stronger guarantee (a value used before it is durable could come round again), so `bins/wayfinder-tap/src/boot_epoch.rs` syncs the directory itself.

Fix: open the parent directory and `sync_all` it after the rename in `save_via_tmp`, on Unix, and return its error. Then drop the copy in `boot_epoch.rs` and the doc comment's exception. Decide whether `clear` (the unlink) needs the same. Out of the security lane, so filed rather than fixed.

## Summary of Changes

`FileStore` flushes the directory after a save's rename and after an erase or scrub, and returns an error if that fails. A filesystem that cannot flush a directory (EINVAL, unsupported) is let through. The copy in `wayfinder-tap`'s `boot_epoch.rs` is gone.

Reached from the driver's revocation store (`libs/wayfinder-driver/src/driver.rs:1103`), the settings store (`libs/wayfinder-server/src/settings.rs:407`) and the boot counter (`bins/wayfinder-tap/src/boot_epoch.rs:40`).
