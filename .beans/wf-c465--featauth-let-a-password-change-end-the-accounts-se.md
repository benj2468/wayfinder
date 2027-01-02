---
# wf-c465
title: 'feat(auth): let a password change end the account''s sessions'
status: todo
type: feature
priority: low
tags:
    - agent::security
created_at: 2027-01-02T13:35:58Z
updated_at: 2027-01-02T13:35:58Z
---

🤖 Changing an account's password (set_user_password in libs/wayfinder-server/src/authority.rs) does not revoke the sessions it already holds. Before wf-107 a session ended at its TTL (eight hours by default). Once clients renew (RenewSession, wf-107), a session renews for as long as its holder stays connected, so a session taken before a password change outlives it. The control that ends it today is RevokeUserSessions (the dashboard's and wayfinderctl provider user's revoke-sessions). Decide whether set_user_password should also revoke, or take a flag, and test it.
