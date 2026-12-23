---
# wf-5dpa
title: 'fix(infra): wayfinder-ca.sh secrets reports success when the ca did not start'
status: todo
type: bug
priority: normal
tags:
    - area::infra
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced**: start with a failing test.

**Where.** `scripts/wayfinder-ca.sh:345`.

The remote script has no `set -e` and ends in `|| true`, so ssh returns 0 whatever `systemctl is-active` said, and the script prints "wayfinder.service restarted". A failed `chown` or `chmod` of the secrets is hidden too.

**Smallest fix.** `set -e` as the first remote line, as `cmd_user_add` has.
