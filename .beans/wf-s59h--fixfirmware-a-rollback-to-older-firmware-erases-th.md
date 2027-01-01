---
# wf-s59h
title: 'fix(firmware): a rollback to older firmware erases the identity when the record version is newer'
status: draft
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T16:24:08Z
updated_at: 2027-01-01T16:24:08Z
---

🤖 Found while doing wf-q8hw. `load_or_init_record` treats a record with an unknown version byte as corrupt: it erases it and mints a fresh seed on the next boot. A DK that a trial boot reverts to older firmware, after the newer one wrote a newer record version, loses its identity and certificate. wf-q8hw writes version 3 only while encryption is on, so a node that never turns it on is unaffected. Decide whether an unknown *newer* version should be left on flash (run without an identity) rather than erased.
