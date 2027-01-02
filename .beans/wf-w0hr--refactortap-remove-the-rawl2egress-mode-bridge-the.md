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

**Why.** A `RawL2Egress` node cannot seal unicast end to end (design 70 §3.1, §7), so it cannot join a `strict` mesh, and a mesh with one has to run in `check`. The frames it carries are not the node's own: they come from whatever is plugged into the NIC, under their own MACs, and even the host's own traffic uses the NIC's hardware MAC, not its mesh identity. A TAP bridged with the same port gives the same reach (anything on the wire is on the mesh), and the node's own traffic is then end to end. Machines behind the port are the wf-cl1m problem either way, so nothing is lost. One fewer egress also means one fewer raw-socket carrier needing `CAP_NET_RAW`.

**What goes:**
- `libs/wayfinder/src/config.rs`: the `RawL2Egress` variant and `RawL2EgressConfig`, and the `RawL2Egress` arm of `mac_state_path`. A config that still names it must fail at startup with a message naming the replacement, not parse as something else.
- `libs/wayfinder-driver/src/raw.rs`: `RawL2Egress` and `build_raw_l2_egress`, and its non-Linux stand-in, and their re-exports in `libs/wayfinder-driver/src/lib.rs`. **Keep `RawL2Link`, `build_raw_l2_link` and `build_raw_ip_link`**: those are mesh links, not the egress.
- `bins/wayfinder-tap/src/main.rs`: the egress arm.
- `nix/modules/wayfinder.nix`: `RawL2Egress` in `derivedRawNetworkAccess`. A `RawL2`/`RawIp` link still needs raw access.
- `nix/modules/wayfinder.nix`, `services.wayfinder.ethernetAccess` (the option block and its header comment): it stays, but it no longer describes a `RawL2Egress` NIC. With a bridge, the static address and dnsmasq belong on the bridge, not on the NIC it enslaves, so `interface` names the bridge. wf-r5on re-points the Orin's `ethernetAccess.interface` at its bridge, because the Orin loses DHCP on the wire otherwise; this bean rewrites the option's descriptions and header comment to say "the bridge the TAP and the Ethernet port share".
- `nix/tests/ethernet-egress.nix`: rewrite it as a TAP bridged with an Ethernet port, with the same assertion (a machine on the wire reaches the mesh).
- Docs: the root CLAUDE.md (the NixOS module paragraph), design 70 (§3.1's row and §7's limit go away). The implemented design 11 stays as history.

**The bridge.** Prefer the host's own network configuration over new code in `wayfinder-tap`: on NixOS, a systemd-networkd `.network` matching the TAP's name with `Bridge=`, so the TAP joins the bridge when `wayfinder-tap` creates it, and again after a restart. Add a `wayfinder-tap` option to enslave the TAP only if networkd cannot do it.

Two things to get right:
- **MTU.** Encryption lowers the TAP's MTU by 34 (design 70 §3.2). A bridge cannot fragment, so a machine on the wire sending full 1500-byte frames would lose them. The node sets the bridge's MTU to the TAP's (networkd `MTUBytes=` on the bridge's `.netdev`). It cannot set a machine's own MTU, but its DHCP server can advertise one: `ethernetAccess` adds DHCP option 26 (interface MTU) to its dnsmasq, set to the TAP's MTU. A machine with a static address has to be set by hand, and the docs say so. The rewritten NixOS test checks the laptop's leased MTU and sends a frame of that size across.
- **Access.** Anyone who can plug into the port gets L2 access to the mesh, exactly as with `RawL2Egress` today (its doc says so). The bridge does not change that. Keep the warning.

**Order.** wf-r5on moves the Orin, the one deployment that uses this mode (`nix/machines/orin-nano/common.nix`), to a bridged TAP first. This bean then deletes the mode.

**Lanes.** `nix/` and the NixOS test are infra's. The Rust half (`wayfinder-tap`, `wayfinder-driver`, `libs/wayfinder`'s config) is outside infra's lane. Two options:

- (a) infra takes the whole bean in one PR, with the Rust files flagged out of lane for Ben's sign-off.
- (b) split the Rust half into its own bean for the security-engineer (who has been doing the `wayfinder-tap` work, #743 to #745), blocked by this one's nix half.

**Recommendation: (a).** The halves cannot land apart without breaking `main`: `nix/tests/ethernet-egress.nix` and `derivedRawNetworkAccess` name `RawL2Egress`, so deleting the Rust variant first breaks the NixOS test and the module's evaluation of a config that names it, and rewriting the nix half first leaves the Rust deletion with nothing to prove it. The Rust half is a deletion plus one startup error with a test, small enough to review beside the nix change. Ben confirms by merging this bean.

Done when: no `RawL2Egress` remains outside `.beans/archive` and implemented designs, a config naming it fails with that message, the rewritten NixOS test passes, and the Orin runs on a bridged TAP.
