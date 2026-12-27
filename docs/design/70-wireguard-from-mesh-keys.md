# 70 — WireGuard set up from the mesh's own keys

**Status:** Proposed. Ben asked for this as the next step (2026-12-26). Merging accepts §9's
recommendations and parks design 27.

**Scope:** `wayfinder-tap` on Linux sets up the kernel's WireGuard between mesh members, using
the certificates they already hold. New host-only crate `libs/wayfinder-wireguard`, one optional
block in `TapConfig`, one read-only accessor on `OgmAuth`, one management request.
**Not touched:** the routing engine, the advert and radio formats, the certificate, the boards.

---

## 1. Motivation

Wayfinder signs traffic but does not encrypt it, so every relay and anyone in radio range can
read it. An operator can run WireGuard over the TAP today, but has to copy every node's key and
address to every other node, and remove a lost node by hand on each one. Wayfinder already knows
who the members are, what their keys are, and who has been revoked. Ben, 2026-12-26: "automatic
wire guard orchestration should be the next step, using keys from the wayfinder mesh already
provisioned by the authorization block."

**How this relates to `wayfinderd` (design 69, PR #599, an idea):** same program. `wayfinder-tap`
gains this one option and keeps its name. Nothing else in design 69 is needed here: no mesh-wide
addressing, names, neighbour-lookup answering or joining of meshes.

## 2. Goals and non-goals

**Goals**

- One setting, off by default. No keys, addresses or peers to type in.
- No new mesh messages, and nothing sent while idle.
- Revoking a node cuts its tunnel at every node that learns of the revocation.
- Use the kernel's WireGuard unchanged.

**Non-goals**

- Boards as tunnel ends (they have no IP stack). They relay encrypted traffic as they do any other.
- Machines behind a node: a bridged TAP or `RawL2Egress`.
- Encrypted multicast, for now. Ben wants it, and WireGuard cannot do it (§10), so it gets its own
  design (wf-mc5e). Until then mDNS and default ROS 2 discovery keep using the plain TAP.
- Paths over a link that cannot carry the tunnel's packets. IPv6 needs 1,280 bytes inside the
  tunnel, about 1,421 in a mesh frame (1,373 with short headers). This goes by size, not by radio:
  any link that carries that much works.

## 3. Design

### 3.1 The key is the one in the certificate

Every membership certificate already carries the node's X25519 public key (`x_pubkey`), and
WireGuard keys are X25519 keys. A node also already holds the certificate of every originator
whose advert it accepts, not only its neighbours' (`verify_ogm`, `cache_neighbor`). So **each node
already has every member's WireGuard key**, and nothing needs to be sent. The private half comes
from the identity seed, as today (`Keypair::from_seed`).

Design 69 proposed a separate WireGuard key instead, to avoid one secret serving two protocols.
This design reuses the certificate's key:

| | reuse the certificate's key | separate key |
|---|---|---|
| fits "keys already provisioned" | yes | no, a new key has to be provisioned |
| extra airtime | none | 32 bytes in every full certificate, or a signed record fetched per pair |
| certificate change, boards updated | none | yes, unless fetched separately |
| one secret in two protocols | yes | no |

**Reuse goes against the usual advice.** WireGuard is built on Noise, whose specification says a
static key "should not be used outside of Noise", because reuse "would require extremely careful
analysis" ([§14](https://noiseprotocol.org/noise.html)). **Nobody independent has done that analysis.**
The case for it here: the two uses turn the shared secret into keys differently. Ours is one hash
of 53 bytes, `BLAKE2s("wayfinder-pairwise-v1" ‖ dh)`. WireGuard feeds it to HKDF over
HMAC-BLAKE2s, whose hash inputs all start with a 64-byte key block, so the two never hash the same
input. Neither outputs the raw secret, and ours only runs against keys the mesh root has signed.
**The security review should check this point first.** If it fails, the way out is a separate key
in the certificate (the right-hand column). What reuse costs in practice: the kernel now
holds the key too, and a process with `CAP_NET_ADMIN` can read it with `wg show`. Whoever has it
can forge that node's per-hop tags as well as open its tunnels. It cannot sign adverts, which
use the Ed25519 key. Root could already read the seed file.

### 3.2 Two addresses, neither configured

- **Outside, on the TAP:** the IPv6 link-local address the kernel derives from the MAC
  (`fe80::` + EUI-64). The MAC comes from the identity key, so any node can work out any other's
  address from its certificate. The daemon adds it if the kernel has not. It also writes each
  peer's MAC into the kernel's neighbour table, so the tunnel never sends a neighbour lookup.
- **Inside the tunnel:** one IPv6 address per node, computed from its Ed25519 key:

  ```
  prefix/48 = fd ‖ first 40 bits of BLAKE2s("wayfinder-tunnel-prefix-v1")
  address   = prefix ‖ first 80 bits of BLAKE2s("wayfinder-tunnel-addr-v1" ‖ ed_pubkey)
  ```

  It is the same after a restart and after moving to another mesh with the same identity.
  WireGuard drops any packet whose inner address does not belong to the key that sent it, so one
  member cannot use another's address. Taking one over would need a second key whose hash
  matches 80 bits, and a certificate for it.

**Applications have to use the tunnel address.** Traffic to a node's existing TAP address, such
as `10.0.0.7`, still goes out unencrypted. The setting's documentation and the CLI must say so.

**IPv4 comes in a later PR** (wf-v4qa). Programs that only speak IPv4 cannot use the tunnel until then. An
IPv4 address has room for about 22 bits of the key's hash, so two nodes can get the same one:
about 1 mesh in 8,500 at 32 nodes, and 1 in 9 at 1,000. The authority already sees every member,
so it refuses to enrol a node whose address is taken, and that node makes a new key. The
certificate does not change, and nothing is added on the air. The range has to be a setting,
because any private IPv4 range may already be in use at a site, and Tailscale uses `100.64.0.0/10`.

The `/48` is routed to the tunnel interface only. If a node has no peer for an address, the
kernel returns an error. It never falls back to the plain TAP (tested, §5).

### 3.3 Peers follow the mesh

Once a second, a task in the daemon reads the router through its existing read lock, works out
which peers should exist, and changes only what differs in the kernel. `libs/wayfinder-wireguard`
holds that comparison as a pure function, `(current peers, wanted peers) -> changes`.

| event | change |
|---|---|
| an advert signed under a node's certificate verifies | add the peer |
| the node is revoked, or its certificate expires | remove it, which ends its session at once |
| its key only drops out of the router's cache | keep it until its certificate expires |
| this node changes mesh or identity (`SetAuth`), or is itself revoked | replace all of them |

**A peer needs a verified advert, not only a certificate** (`NeighborKeys::last_ogm` is set). The
node's own signature covers its certificate, and so its X25519 key. Without this rule, whoever
holds the mesh root key could issue a certificate with a node's real identity but their own
X25519 key, and answer in that node's place.

Adding a peer sends nothing. WireGuard starts a handshake when the first packet is sent, and
`PersistentKeepalive` stays off.

The code stops at 1,024 peers, the host profile's key capacity. That is a safety limit, not a target:
one mesh is meant for about 32 nodes (design 65). Boards hold no peers.

### 3.4 Nodes whose clock is wrong

WireGuard refuses a handshake whose timestamp is older than the last one it accepted from that
peer. A node with no battery-backed clock can restart in the past, and is then refused. In the
test a node that came back an hour behind got none of its packets through for the 30 s we
watched, and removing and re-adding its peer at the other end fixed it.

So the task re-creates a peer whose last handshake is over 180 s old, which is when WireGuard
stops accepting the old session anyway. An affected node is therefore cut off for up to about
three minutes. Re-creating a peer also forgets the old timestamp, so an attacker can replay a
recorded first message and draw one 92-byte answer. It gains no session.

### 3.5 Short headers

Each encrypted packet carries 48 bytes of IPv6 and UDP headers that the receiver can rebuild:
both addresses follow from the Ethernet header, and the port is fixed. `wayfinder-tap` handles
every TAP frame, so it strips those 48 bytes before the mesh and rebuilds them after. The short
form uses EtherType `0x88B6` *inside* the bridged frame. This is the only new format, and it is
seen only by the two ends. Frames that do not match exactly are left alone.

A frame is rebuilt only if its first bytes are a WireGuard message (type 1 to 4, then three
zeros). The parser reads remote input, so it gets a fuzz target. The checksum is recomputed,
and any error is caught by WireGuard's own check.

## 4. What it costs

Nothing while idle. In use, per packet, measured at the TAP:

| inner IP packet | plain frame | WireGuard | with short headers |
|---|---|---|---|
| 49 bytes | 63 | 158 (+95) | 110 (+47) |
| 104 bytes | 118 | 206 (+88) | 158 (+40) |
| 1,331 bytes (largest) | 1,345 | 1,425 (+80) | 1,377 (+32) |

Short headers cut the added bytes by half or more. They also let a full-size frame fit ESP-NOW's
1,470-byte limit, which it misses by 2 bytes otherwise (1,425 plus 47 of mesh headers).

First contact adds one round trip and 268 bytes with short headers (364 without), and the
handshake repeats about every two minutes while traffic flows. A receiver that has nothing to
send back also sends one 46-byte frame after 10 s.

**A peer that has not turned this on** never answers. WireGuard then retries for 90 s,
about every 5 s, at 162 bytes each. This happens only if someone sends to its tunnel address.

## 5. What was tried

Three network namespaces on one bridge, under Ubuntu's 6.8 kernel in a virtual machine, with keys
derived as `Keypair::from_seed` does. This tested kernel WireGuard's behaviour. No Wayfinder node ran.

| question | result |
|---|---|
| do idle peers send anything? | no WireGuard frame in 30 s, 6 peers set up |
| does the tunnel cause neighbour lookups? | none seen, with fixed neighbour entries |
| no peer for an address | the sender gets an error, and nothing is sent |
| peer removed at one end only | traffic stops both ways at once |
| restart with the clock 1 h back | 30 of 30 pings lost. After re-adding the peer, 10 of 10 arrive |
| 48 header bytes stripped and rebuilt | the 12 frames sent matched the originals except the flow label |

Then with PR 1's code: three `wayfinder-tap` nodes in the same kind of virtual machine, two of them
reaching each other only through the third.

| question | result |
|---|---|
| tunnel up | both nodes had their peers 4 s after starting |
| what the relay carries | 46 WireGuard frames for 16 pings and their replies, and no plain text. With no traffic, no WireGuard frame in 20 s |
| revoke a node | the other end drops it 1 s after the command, and pings fail |
| restart with the clock 1 h back | the mesh recovers within 52 s, the tunnel between 141 s and 168 s, when the 180 s rule fires |

Scripts and output are in `design-70/` on `claude/project-thread-le752i`, not for merging. **Not tried:**
many peers, and a lossy mesh.

## 6. Security

| | before | with this |
|---|---|---|
| someone in radio range, or a relay, reads the data | yes | no |
| a member pretends to be another member inside the tunnel | yes, by IP | no |
| a revoked node reads new traffic | yes, if in range | no, once the sender has heard of the revocation |
| a stolen seed opens recorded traffic | not applicable | no, WireGuard has forward secrecy |
| someone sees who talks to whom, when and how much | yes | yes |
| a relay drops or delays traffic | yes | yes |

- A holder of the mesh root key can enrol a new node of their own, but cannot read traffic
  between two others (§3.3).
- Services listening on all addresses become reachable at the tunnel address by any member, as
  they are on the TAP today.
- The tunnel address never changes, so it identifies the node wherever it goes.

## 7. Settings and what an operator sees

```yaml
local_egress:
  type: Tap
  device_name: tap0
  wireguard: {}            # absent = off
    # device_name: wfe0    # the encrypted interface ("Wayfinder encrypted")
    # port: 51820          # the UDP port WireGuard uses on the TAP, the same on every node
    # mtu: 1331            # largest packet in the tunnel, 1280 to the TAP's MTU minus 80
```

- **`wfe0` is a second interface beside the TAP.** The kernel's WireGuard makes it, and it
  carries IP only, like a TUN. Programs reach it through the tunnel address. The TAP stays as it is,
  and WireGuard's own packets travel over it.
- **There is no cipher to choose.** WireGuard has one fixed set (ChaCha20-Poly1305, Curve25519,
  BLAKE2s). Changing it means changing the protocol.
- **Linux 5.6 or newer**, where WireGuard became part of the kernel, built with `CONFIG_WIREGUARD`.
  Tested on 6.8 and 6.18.
- **On the Orin** the image runs NixOS with NVIDIA's 6.8 kernel, and nothing in its build turned
  WireGuard on. Step 1 does (`nix/machines/orin-nano/common.nix`), so no manual step is
  needed for the kernel. The image also has no TAP: it uses `RawL2Egress` for its Ethernet port,
  and the tunnel needs a TAP (§2). That part is open (wf-r5on), and nothing has run on the board.
- **Startup fails with a clear message** if the kernel has no WireGuard, IPv6 is off, or the TAP
  MTU is under 1,360. The tunnel's MTU is the TAP's minus 80. A container needs the host's kernel
  module and `net.ipv6.conf.all.disable_ipv6=0`.
- **A node not yet enrolled** starts with no peers, and gains them when it joins a mesh.
- **`GetWireGuardStatus`**, a read over the management API: this node's tunnel address, and each
  peer's MAC, address, last handshake and bytes each way. `wayfinderctl wireguard` prints it. This is host
  state, so it lives in the daemon, not in `CentralRouter`. No private key is ever returned.
- It needs `CAP_NET_ADMIN`, which a TAP node already has. No node gains a capability.

## 8. Build order and tests

The epic is wf-w1rg. Each step is one bean and one PR.

| step | bean | contents | main tests |
|---|---|---|---|
| 1 | wf-t4nl | addresses, peer comparison, kernel set-up, the setting, the clock rule | fixed address examples. Each row of §3.3. A certificate without an advert adds no peer. NixOS test: two nodes enrol and ping through the tunnel, and a relay's capture holds no plain text. Revoke one and it stops |
| 2 | wf-k9rv | the review of §3.1's key reuse | none, the answer goes into §3.1 |
| 3 | wf-h7sq | short headers | round trip for every message type. A frame that differs in any field is left alone. Fuzz target. The same NixOS test with captured frame sizes |
| 4 | wf-g3sx | `GetWireGuardStatus` and its CLI command | request table and CLI tests |
| 5 | wf-d8bw | the dashboard | dashboard tests against the mock node |
| 5 | wf-c6nt | container files | two container nodes reach each other |
| 5 | wf-z2wt | the website's encryption text | none |
| 5 | wf-v4qa | IPv4 tunnel addresses (§3.2) | the authority refuses a taken address. NixOS test over IPv4 |
| 5 | wf-r5on | the Orin (§7) | a flashed Orin reaches another node |

Steps 2 and 3 come before anyone relies on the tunnel, because either can change what both ends
must agree on. The steps marked 5 can go in any order.

The kernel is reached through a small trait, so step 1's logic is tested without root.

## 9. Decisions

Merging accepts these:

1. **Reuse the certificate's key** (§3.1) rather than provision a second one, if the security review
   agrees.
2. **IPv6 tunnel addresses first, IPv4 later** (wf-v4qa), computed from the key and checked by the authority.
3. **Plain traffic is still allowed** on the TAP while this is on. A setting that blocks it can follow.
4. **Park design 27** (encrypting each radio link). It would still be the way to protect boards,
   LoRa and the mesh's own adverts, which this does not. Its status line changes in this PR. Under
   the tunnel it would only add hiding who talks to whom, at the cost of more bytes on every hop.

## 10. Alternatives

- **Design 27, or our own end-to-end encryption.** More code and cryptography of our own, for what
  WireGuard already does on Linux.
- **WireGuard inside our process** (`boringtun`, BSD-3). It would send short frames without §3.5
  and work on macOS. It moves encryption out of the kernel and makes us track its fixes. Worth
  another look if macOS nodes matter.
- **Tailscale with our Headscale** (design 08), run over the TAP. It would encrypt, and stays the way
  to join sites. If the coordination server goes down, nodes that are already connected
  [keep working](https://tailscale.com/docs/reference/coordination-server-down) until their keys
  expire, but no node can be added or have its keys revoked. A node that restarts meanwhile needs a
  saved copy of the network map, which is
  [new in client 1.104 and off by default](https://tailscale.com/docs/reference/client-side-netmap-caching).
  Whether that works with Headscale is unknown. Here each node already holds its certificate and hears
  the others' over the mesh, so an offline group works from a cold start and still learns revocations.
- **WireGuard for multicast.** It has none: an address belongs to one peer, so a group address can
  reach only one. The standard is a key shared by the group: IPsec multicast with
  [G-IKEv2](https://www.rfc-editor.org/rfc/rfc9838.html) (RFC 9838, 2025, replacing GDOI), or MACsec on
  a LAN. One transmission then serves everyone, but every revocation needs a new key at every
  remaining member. Sending each member its own copy over WireGuard is far simpler and costs one
  transmission each. Which to use on a shared radio is the question for wf-mc5e.
- **Yggdrasil** (design 69 §7). It knows nothing of our certificates or revocations.
- **A guide for doing it by hand.** Leaves the key copying and the revoking to the operator.

## 11. Where the code goes

| part | file |
|---|---|
| the two addresses | `libs/wayfinder-wireguard/src/addr.rs` (new) |
| private key for the kernel | `libs/wayfinder-auth/src/key.rs`, `std` only |
| which members qualify | `libs/wayfinder/src/auth/pairwise.rs`, beside `neighbors()` |
| peer comparison, kernel calls, short headers | `libs/wayfinder-wireguard` |
| the setting | `TapConfig` in `libs/wayfinder/src/config.rs` |
| starting it, wrapping the TAP | `bins/wayfinder-tap/src/main.rs`, `src/tap.rs` |
| status request | `libs/wayfinder-protos`, `libs/wayfinder-server/src/transport.rs`, `bins/wayfinder-ctl` |
| the firewall rule for the tunnel's port | `nix/modules/wayfinder.nix` |
| test with real nodes | `nix/tests/wireguard.nix` |
