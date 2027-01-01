---
# wf-cqn3
title: 'fix(containers): encryption cannot be turned on over the 1280-byte tunnel'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T16:28:07Z
updated_at: 2027-01-01T16:28:07Z
---

🤖 containers/node-vpn.yml sets the TAP mtu to 1191 for the Tailscale tunnel. Encryption takes 34 more, and wayfinder-tap refuses below 1280 after that (the computed IPv6 address needs it), so a tunnel node cannot turn `encryption` on. The same bound applies to any NixOS spoke whose only link is the tunnel. Fitting needs a TAP mtu of 1314, so a full frame is then about 123 bytes over the tunnel's MTU: either fragment it (UDP or wayfinder), or allow encryption without the computed address. Found in wf-c6nt.
