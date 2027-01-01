---
# wf-f9l1
title: 'feat(tap): reach machines bridged behind a node (design 78)'
status: todo
type: feature
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:10:48Z
updated_at: 2027-01-01T22:46:13Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
    - wf-41bd
---

Build docs/design/78: seal the host's whole Ethernet frame (one form, MTU 1454), the encryptor as the only remote feeder of design 79's machine table when encryption is on, the claim rules (first claim holds, never evicted, CERT_FLAG_BRIDGE) and the machines' address table. Waits for wf-t4nl (unicast end to end on the TAP) and wf-41bd (design 79's table in the router).

wf-r5on's done-when, 'a machine behind the Orin's port is reached under check', cannot be met until this and wf-41bd land.

Done when: the tests of design 78 §6 pass, including its NixOS test (a namespace behind a bridge pings a namespace across an encrypted mesh), and a machine on the Orin's Ethernet port is reached through wf-r5on. The bridge flag half (CERT_FLAG_BRIDGE in wayfinder-auth, and the authority recording it) touches keys and credentials, so that PR waits for Ben.
