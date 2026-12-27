---
# wf-86oj
title: 'fix(ctl): cert init-ca --generate and cert keygen overwrite an existing seed without asking'
status: completed
type: bug
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:19:42Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `init_ca_generate_keeps_an_existing_root_seed` and `keygen_keeps_an_existing_identity_seed` in `bins/wayfinder-ctl/src/cert.rs`. They cover the overwriting, not the file mode.

**Where.** `bins/wayfinder-ctl/src/cert.rs:670`, `write_secret`, called by `init_ca` and `keygen`.

`std::fs::write` truncates whatever is there. Running `cert init-ca --generate --out-seed root.seed` twice replaces the mesh root key; without a backup, the root of every issued certificate is gone.

The file is also created with the umask's mode and narrowed to 0600 after the seed is in it. `save_via_tmp` in `libs/wayfinder-storage/src/file.rs:152` does the same with its `.tmp`, although `with_mode` promises the blob is never briefly world-readable.

**Smallest fix.** In `write_secret`, open with `create_new(true)` and `.mode(0o600)`. In `save_via_tmp`, create the file with the mode, and set permissions before `write_all` to cover a leftover `.tmp`.

## Summary of Changes

`write_secret` creates the file with mode 0600 and refuses one that exists, so `cert init-ca --generate`, `cert keygen` and `auth enroll` never replace a key. `FileStore` puts its mode on the `.tmp` file before the blob is written.
