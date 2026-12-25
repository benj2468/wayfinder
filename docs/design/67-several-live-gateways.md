# 67 — Several gateways live at once

**Status:** Proposed. Merging accepts the recommendations in §9. Depends on design 65.

**Scope:** how nodes choose between many Linux gateways that join the same two
meshes. Would touch `libs/batman` (two advert records), `libs/wayfinder` and
`wayfinder-auth` (reading and signing them), and `bins/wayfinder-tap` (Linux
routes). **Not touched:** boards do not become gateways, and the way routes are
ranked does not change. No product code is in this PR.

---

## 1. Motivation

Design 65 joins two meshes through two Linux gateways, with VRRP keeping one of
them active. Ben asked (2026-12-25) whether that is a single point of failure, and
then what happens with 20 buoys between a group of drones and a group of
submarines: does something have to decide which buoy is the bridge?

**No. Every buoy should be a bridge at once,** and each sender picks the best one it
hears. Choosing one bridge is what hurts: a submarine next to a buoy must send
across the whole field to reach the chosen one.

One small thing does need cooperation: telling the submarines that a buoy has died,
because their own adverts are too slow to show it (§3.4).

## 2. Goals and non-goals

- Lose no more than one gateway's share of the traffic when that gateway dies.
- Keep working when gateways do not all hear each other.
- Add very little to a slow link.
- **Not goals:** gateways on boards (Ben, 2026-12-25), carrying one mesh's adverts
  into the other, keeping a connection's address when a node changes mesh, and
  replacing VRRP on small fast borders (§6).

## 3. Design

"Far side" is the other mesh, seen from the node in question.

### 3.1 A gateway says what it reaches

A gateway adds a **gateway record** to its own adverts in each mesh. Relays already
carry records they do not know, so only the nodes that choose need to read it.

| field | bytes | meaning |
|---|---|---|
| header | 4 | the existing TVLV header, with a new type |
| flags | 1 | bit 0: "I reach the far side now" |
| IPv4 address | 4 | the gateway's address in this mesh |
| twin | 6 | the MAC of the same machine's node in the other mesh |
| hosts | 5 each, up to 16 | IPv4 address and route quality of a far-side host |

- **Bit 0 is about now.** A gateway clears it when its other radio is down, or when it
  holds no fresh route to the hosts it is configured to serve (here, the base).
- **The hosts list goes only into the fast mesh.** On the slow side the flag is enough.
- **The address and MAC spare an ARP exchange,** a broadcast over the slow link.
- The twin lets one gateway tell that "quiet on the air" and "this node under water"
  are the same machine.

### 3.2 Each node picks for itself

A Linux node with a host behind it picks the gateway with the best route quality
among those that have bit 0 set and are fresh. It changes only for one that is
better by 20 (of 255), so it does not flap. `wayfinder-tap` then sets the
kernel's route and neighbour entry for that gateway.

**Fresh has to be checked here.** The router keeps a dead node's last quality until
the route times out, so quality alone would hold on to a dead gateway. The prototype
calls a gateway stale after three of its learned advert intervals.

### 3.3 Gateways help each other deliver

- **Handing over.** A gateway that cannot deliver a packet sends it to the best other
  gateway instead of dropping it. Under water this saves a submarine from waiting for
  the next advert when its buoy loses only its radio. Each packet may do this a few
  times at most, counted by its IP TTL.
- **Replies.** A sender in the fast mesh uses its nearest gateway. That one looks at
  the hosts lists and passes the packet once, over the fast mesh, to the gateway
  that hears the submarine best. So a drone needs no list of submarines.
- Both are ordinary Linux routes through another gateway. They need
  `send_redirects=0`, and `rp_filter` off or loose, since the two directions often use
  different gateways (25% of submarines here). A **stateful firewall or NAT on a
  gateway would break** for the same reason.

### 3.4 Telling the slow side that a gateway died

Adverts under water are up to 5 minutes apart, so a submarine may take many
minutes to notice. The other gateways notice within about 30 s, over the air.

1. A gateway hears that another's adverts have stopped in the fast mesh.
2. It waits, longer if its own route to the dead one is worse, and stays quiet if
   somebody else speaks first. Two speaking at once is harmless.
3. It sends one extra advert in the slow mesh with a **gone record** (14 bytes: header,
   the dead gateway's MAC there, and the last sequence number heard from it).
   The next regular advert repeats it.
4. Any newer advert from the named gateway cancels the record at once.

**If three or more go quiet together, nobody speaks.** That looks like the radio
network splitting, not like deaths, and the others are probably fine.
In the split runs about 4 notices per run still got out, because adverts stop at slightly
different times. Listeners' own rule (§3.5) limits the harm.

This is not an election. Nobody holds a role, and nothing waits for agreement.

### 3.5 Who may say that a gateway is dead

A false or mistaken notice could steer traffic away from a live gateway. Five rules:

1. **Only gateways may speak.** On a mesh with certificates the root key grants a new
   `gateway` flag. Gateway and gone records from a node without it are ignored.
2. **The records are signed.** Today's advert signature covers the sender, the sequence
   number and the certificate, but *not* other records, so a relay could change them.
   The signature must cover these two.
3. **A notice only moves a gateway to last place.** It is never struck off, so a node
   whose only gateway is falsely reported keeps using it.
4. **A listener ignores all notices while three or more gateways are named,** the same
   rule as for speakers.
5. **A listener accepts one notice per speaker each minute.** The speaker says each
   thing at most once in 5 minutes.

What a lie does, measured with a submarine that lies every minute (§4's scene, rules
1, 2 and 5 off, so it is believed):

| what it does | readings that arrive |
|---|---|
| nothing | 94% |
| says the busiest buoy is dead | 93.5 ±0.7% |
| says all 20 are dead, and buoys are struck off | 60.0 ±2.5% |
| the same, with rule 3 | 74.1 ±2.4% |
| **the same, with rules 3 and 4** | **87.9 ±1.3%** |
| sends as many messages that nobody acts on | 87.1 ±1.6% |

With rules 3 and 4 the lie itself does nothing. What is left is the cost of 20 extra
messages a minute, which any member can cause today without these records.

Letting the accused buoy answer "I am alive" was also tried: 94.0 ±1.0%, no clear gain
over 93.5%, for one more message. Not recommended.

**A hacked gateway** can still lie about one or two others, or claim to reach the base
and swallow traffic. The first costs little. The second is the trust design 65
already puts in a gateway: revoke it. **On a mesh without certificates anyone can do all of this,**
as they can already forge any advert.

### 3.6 Fewer adverts under water

Gateways should not repeat each other's adverts on a slow link, as an option that is
off by default. Here it cut the time the channel is busy from 31% to 23% with no
traffic. The submarines still repeat them, and every buoy is heard directly by those
who would use it. Do not turn it on where a gateway is the only relay to another.

## 4. Results

The real routing code in the simulator. 20 buoys about 3 km apart on a 5 by 4 grid, 12
submarines, 6 drones and a base. Radio reaches 4.2 km, sound about 3.5 km. Each
submarine sends a reading a minute and gets an instruction about every 5 minutes. At 50
minutes something breaks, for the last 25 minutes.

8 seeds that were not used while designing. The new records' bytes are counted at 6
to a buoy's advert under water, and 4 plus 5 per host on the air. ± is the standard error.

| | one active buoy (VRRP) | all live, nothing more | **this design** |
|---|---|---|---|
| readings that arrive | 46.4 ±1.7% | 93.2 ±0.8% | **94.0 ±0.8%** |
| instructions that arrive | 47.9 ±2.4% | 89.2 ±2.4% | **93.1 ±1.4%** |
| hops under water, readings | 2.9 | 1.0 | 1.0 |
| channel busy under water, no traffic | 38% | 31% | 23% |
| readings after the busiest buoy dies | 47.0 ±2.7% | 84.2 ±0.9% | **93.1 ±0.3%** |
| … from its own submarines, first 5 min | 41% | 0% | **70%** |
| … and 5 to 10 min | 47% | 4% | **89%** |
| readings after it loses only its radio | 53.0 ±1.3% | not run | **94.4 ±0.7%** |
| readings after the radio network splits in two | 24.7 ±5.2% | not run | **71.4 ±3.8%** |

- **All live, nothing more, has a trap.** Submarines keep sending to a dead buoy for
  many minutes: a third of their readings are still lost 20 to 25 minutes later. The notice is what fixes that.
- **VRRP does what it promises and is still a bad fit.** After the split there were two
  active buoys in all 8 runs, and the losses come mostly from the long way under water.
- **A split is only partly solved.** Submarines beside the buoys that still reach the
  base get 95%. The others get 37%, between 3 and 65% depending on where they are: their
  readings have to cross under water. Nothing short of more radio range fixes that.

Earlier runs on other seeds (6 to 8 each) tried the parts one at a time:

- **Handing over** lifted a radio-less buoy's submarines from 46 to 78% in the first 5 minutes.
- **Adverts four times rarer** had about the same airtime as §3.6 but recovered far more slowly.
- **Keep-alives every 60 s** under water recovered faster than plain adverts but used more
  airtime (33%) than §3.6.
- **Sending replies through the nearest buoy with no hosts list** delivered 56%.

## 5. Edge cases

- **No gateway reaches the far side:** the node has no gateway route, and the host gets "no
  route" at once.
- **Loops while handing over:** two gateways could each think the other delivers. The TTL
  ends it. Replies are passed on only once.
- **A gateway that restarts** numbers its adverts from the start again. The router's
  existing restart handling must clear a gone record too, or the gateway stays last until
  its numbers catch up. Needs its own test.
- **More than 16 hosts on the far side:** the gateway lists those it hears best, and
  another gateway lists the rest. A host in no list is sent through the nearest gateway.

## 6. When to use which

| border | use |
|---|---|
| two or three gateways, all in range of each other, fast links | VRRP (design 65). It needs no Wayfinder change and took over in about 3 s. |
| many or spread-out gateways, or a slow link on one side | this design |

Whether this design can also replace VRRP on a fast border was **not measured**.
Going stale takes tens of seconds there against VRRP's 3 s, so probably not without
keep-alives. `wf-qqos` asks for the first 5 s after a death against design 65 §4.3. That
is measured on design 65's border before anyone suggests replacing VRRP.

**Not chosen:**

- **Electing a bridge**, by VRRP or by our own protocol: §4. Agreement is also hardest just
  when it matters, in a split.
- **Several VRRP groups**, with each submarine given one: shares the load, but somebody
  must assign them, and submarines move.
- **Babel or OSPF.** The right tools between gateways on fast links. On the slow side their
  hellos cost airtime and repeat what adverts already say. Reasoned, not run.

## 7. Old and new nodes together

- **Open mesh:** old nodes ignore the records and relay them. An old node with a host uses
  whatever gateway it was configured with.
- **Mesh with certificates:** covering the records in the signature (§3.5) means an old node
  refuses a *gateway's* adverts. So upgrade all nodes before turning on gateways. This is
  acceptable because no stable version has been released. The alternative is a second
  signature, 64 bytes more in every gateway advert.
- The `gateway` flag needs new certificates for the gateways only.

## 8. Limits of these results

- **Simulated,** with simple acoustics: no echoes, noise or thermal layers. Wayfinder has no
  acoustic modem driver, so this scene cannot be built today.
- **Open mesh only.** A signed advert is about 260 bytes against 42, a heavy load at 10
  kbit/s. Fetching certificates separately (about 112) looks necessary there. Not run.
- **One scene.** Slow submarines, light traffic, one buoy field.
- **VRRP was modelled from its standard,** not run as `keepalived`, and ARP as a repeated
  announcement. The best-placed buoy was preferred.
- **Differences from the prototype.** There the speaker of §3.4 was the closest by position,
  with no waiting, and the notice was its own 28-byte broadcast sent twice instead of a record
  in an advert. The address and twin (10 bytes) were not counted. Handing over and
  passing replies were done in Python, not by Linux.

## 9. Decisions

1. **All gateways live, no election.**
2. **A gateway record in adverts, and each node picks** (§3.1, §3.2).
3. **Gateways hand over and pass replies on** (§3.3).
4. **Another gateway may announce a death, under §3.5's five rules.**
5. **One signature that covers the new records,** upgrading a secured mesh together (§7).
6. **VRRP stays the advice for small fast borders** (§6).

Build order, each step useful alone: the records and the choice, then handing over and
replies, then notices, then §3.6. The scene in §4 goes into `sim/scenarios` with the first
step as its test.

The prototype, raw results and commands are in `design-67/` on the branch
`claude/project-thread-9jda7c` (`15631e33`), not for merging.
