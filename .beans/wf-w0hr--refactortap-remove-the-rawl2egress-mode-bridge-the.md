---
# wf-w0hr
title: 'refactor(tap): remove the RawL2Egress mode, bridge the ethernet port with the tap instead'
status: todo
type: task
priority: normal
tags:
    - agent::infra
    - effort::M
created_at: 2027-01-02T02:45:57Z
updated_at: 2027-01-02T02:45:57Z
parent: wf-w1rg
blocked_by:
    - wf-r5on
---

🤖 Ben, 2027-01-01: remove the `RawL2Egress` local egress, and get the same effect by bridging the Ethernet device with the TAP.

**Why.** A `RawL2Egress` node cannot seal unicast end to end (design 70 §3.1, §7), so it cannot join a `strict` mesh, and a mesh with one has to run in `check`. The frames it carries are not the node's own: they come from whatever is plugged into the NIC, under their own MACs, and even the host's own traffic uses the NIC's hardware MAC, not its mesh identity. A TAP bridged with the same port gives the same reach (anything on the wire is on the mesh), and the node's own traffic is then end to end. Machines behind the port are the wf-cl1m problem either way (design 78), so nothing is lost. One fewer egress also means one fewer raw-socket carrier needing `CAP_NET_RAW`.

**What goes:**
- `libs/wayfinder/src/config.rs`: the `RawL2Egress` variant and `RawL2EgressConfig`. A config that still names it must fail at startup with a message naming the replacement, not parse as something else.
- `libs/wayfinder-driver/src/raw.rs`: `RawL2Egress` and `build_raw_l2_egress`, and its non-Linux stand-in. **Keep `RawL2Link`, `build_raw_l2_link` and `build_raw_ip_link`**: those are mesh links, not the egress.
- `bins/wayfinder-tap/src/main.rs`: the egress arm.
- `nix/modules/wayfinder.nix`: `RawL2Egress` in `derivedRawNetworkAccess`. A `RawL2`/`RawIp` link still needs raw access.
- `nix/tests/ethernet-egress.nix`: rewrite it as a TAP bridged with an Ethernet port, with the same assertion (a machine on the wire reaches the mesh).
- Docs: the root CLAUDE.md (the NixOS module paragraph), design 70 (§3.1's row and §7's limit go away). The implemented design 11 stays as history.

**The bridge.** Prefer the host's own network configuration over new code in `wayfinder-tap`: on NixOS, a systemd-networkd `.network` matching the TAP's name with `Bridge=`, so the TAP joins the bridge when `wayfinder-tap` creates it, and again after a restart. Add a `wayfinder-tap` option to enslave the TAP only if networkd cannot do it.

Two things to get right:
- **MTU.** Encryption lowers the TAP's MTU by 34 (design 70 §3.2). A bridge cannot fragment, so a machine on the wire sending full 1500-byte frames would lose them. Set the bridge's and the wire's MTU to the TAP's, and say so in the docs.
- **Access.** Anyone who can plug into the port gets L2 access to the mesh, exactly as with `RawL2Egress` today (its doc says so). The bridge does not change that. Keep the warning.

**Order.** wf-r5on moves the Orin, the one deployment that uses this mode (`nix/machines/orin-nano/common.nix`), to a bridged TAP first. This bean then deletes the mode.

**Lanes.** `nix/` and the NixOS test are infra's. The Rust half (`wayfinder-tap`, `wayfinder-driver`) is in no role's lane, so it needs Ben's say on who takes it.

Done when: no `RawL2Egress` remains outside `.beans/archive` and implemented designs, a config naming it fails with that message, the rewritten NixOS test passes, and the Orin runs on a bridged TAP.
