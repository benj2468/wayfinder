---
# wf-l8qt
title: 'fix(driver): one lost reply from a rylr998 module stalls the whole node'
status: completed
type: bug
priority: high
tags:
    - area::driver
created_at: 2026-12-22T05:10:00Z
updated_at: 2026-12-22T05:10:00Z
---

🤖 **firmware-engineer**: found by reading the code on a bug hunt for Ben, then reproduced with a real `wayfinder-tap` and a stand-in module on a pseudo-terminal. No LoRa hardware was used.

**What happened.** After each `AT+SEND` the driver waits for the module's `+OK`, with no limit. `RylrClient` has a `timeout` setting, but nothing ever read it. The node's main loop waits for each send, so one reply that never came (a byte lost on the serial line, a module that hung or reset) stopped every link and timer on the node for good. The serial port stays open, so the existing reconnect never ran. A module that never answered its setup commands also hung the node at startup.

**Reproduced.** The stand-in answered three sends and dropped one reply. The node sent nothing in the remaining 33 s of the run. With the fix it reconnected 3.8 s after the drop and carried on.

## Summary of Changes

On a Linux node, a send is given its packets' airtime plus 3 s each, and setup is given 3 s. Past that the link is treated as broken, which reopens the port and sets the module up again.

**Not covered:** boards, the `rylr998-cli` tool and the hardware tests (wf-t5mx).
