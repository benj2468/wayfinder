---
# wf-f9l1
title: 'feat(tap): reach machines bridged behind a node (design 78)'
status: todo
type: feature
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:10:48Z
updated_at: 2027-01-01T15:10:48Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

Build docs/design/78. Waits for wf-t4nl (unicast end to end on the TAP).

Finding from the design (read from the code, not run): unicast to a machine behind a node does not arrive today, sealed or plain. The sender puts the machine's MAC in the BATMAN destination, and the bridge node relays it, finds no route and drops. So design 70 §3.2's 'goes plain' under check is wrong, and wf-r5on's done-when 'a machine behind the Orin's port is reached under check' cannot be met until this lands.

Done when: the tests of design 78 §6 pass, including its NixOS test (a namespace behind a bridge pings a namespace across the mesh), and a machine on the Orin's Ethernet port is reached through wf-r5on. The bridge flag half (CERT_FLAG_BRIDGE in wayfinder-auth, and the authority recording it) touches keys and credentials, so that PR waits for Ben.
