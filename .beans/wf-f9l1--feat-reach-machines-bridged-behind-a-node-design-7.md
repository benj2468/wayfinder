---
# wf-f9l1
title: 'feat: reach machines bridged behind a node (design 78)'
status: todo
type: feature
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:10:48Z
updated_at: 2027-01-01T15:10:48Z
parent: wf-w1rg
---

Build docs/design/78. Waits for wf-t4nl (unicast end to end on the TAP).

Finding from the design (read from the code, not run): unicast to a machine behind a node does not arrive today, sealed or plain. The sender puts the machine's MAC in the BATMAN destination, and the bridge node relays it, finds no route and drops. So design 70 §3.2's 'goes plain' under check is wrong, and wf-r5on's done-when 'a machine behind the Orin's port is reached under check' cannot be met until this lands.

Done when: the tests of design 78 §6 pass.
