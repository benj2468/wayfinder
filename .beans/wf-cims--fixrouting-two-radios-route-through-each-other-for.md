---
# wf-cims
title: 'fix(routing): two radios route through each other for up to two seconds when a new round begins'
status: scrapped
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-24T18:59:51Z
updated_at: 2026-12-25T22:45:00Z
---

🤖 **routing-engineer**: found while measuring design 43 (wf-230).

**What happens.** With nothing moving, two neighbours each name the other as next hop to the same destination, for 0.05 to 2 s. On still deep fields (mobility_sweep, seeds 0-39, two schedule draws) loops of any length, counted whatever the links are, went from 0.284% of routes to 0.444% with design 43. On seeds 0-5 of both populations, `main` had one two-node loop and design 43 about thirty. Packets lost in loops in the reroute sweep fell all the same (135 to 41 over 394 runs), so this costs less than it looks.

**Why, from the tables of five of them (seed 0, default field).** When a new sequence number arrives, the hold on the advertised next hop is released (`advertised_tq = None`, design 47 section 11). Until this node re-floods the new number it may move to any path, including a neighbour's offer from the previous round. If that neighbour makes the same move towards this node, both point at each other until one hears the other's re-flood stamped with its own address. In one of the five the hold had probably been dropped another way: the advertised next hop's path was withdrawn by such a stamp, and the node fell back on an older offer. That one lasted 1.2 s. This is read from table snapshots, not from a trace of the frames.

Design 43 makes it more common because strong neighbours now usually hold a path through each other, where they used to be shut out by whoever was heard first.

**Not decided.** Whether to restrict what a node may move to before it has re-flooded the new number, for example to offers carrying that number. That changes selection, so it is a design doc first, measured on forty seeds or more. `STILL_LOOP_CEILING` in `sim/tests/test_mobility_sweep.py` was raised for design 43 and should come back down with the fix.

🤖 **routing-engineer**: measured on `main` at ec820daf. Five rules tried, none kept: they cut the loops, and no more packets arrive. Build, rules and scripts: `4d371c35` on `agent/routing/hold-across-rounds-measure` (not for merging), rule chosen with `WF_HOLD`.

**How the loops close.** Ten still deep fields (seeds 0-9), tables read every 20 ms. The move described above, made around the time a radio re-floods a new number, closes 138 of the 180 two-radio loops. But they are short: 20 of the 66 s spent in two-radio loops. The rest closes after the re-flood (26 s) or when the path in use is withdrawn or replaced (20 s).

**The rules.** Each remembers which number this node last re-flooded, and with what TQ, until the next re-flood. A path is *clear* if its number is newer than that, or if it carries the same number and was offered at more.

| `WF_HOLD` | rule |
| --- | --- |
| 1 | leave the next hop only for a clear path, also before the new number is re-flooded |
| 2 | as 1, but before the re-flood only for a path with the newest number (the idea above) |
| 3 | as 1, and when the next hop fails, take a clear path first |
| 4 | as 3, and leave the next hop too once its own copy shows it offers no more than we did |
| 6 | as 3, and the next hop gets no exemption at all |

**Loops go down.** Share of routes in a loop, `mobility_sweep` fields without traffic, 40 fields a cell. Intervals are 95% over fields.

| fields | seeds, offset | `main` | rule 1 | rule 2 | rule 3 | change with rule 3, points |
| --- | --- | --- | --- | --- | --- | --- |
| deep, still | 0-39, 0 | 0.406% | 0.323% | 0.281% | 0.299% | -0.177 to -0.046 |
| deep, still | 40-79, 5000 | 0.312% | 0.253% | 0.284% | 0.261% | -0.110 to 0.000 |
| deep, 20 m/s | 0-39, 0 | 0.257% | 0.194% | 0.197% | 0.192% | -0.094 to -0.036 |
| deep, 20 m/s | 40-79, 5000 | 0.229% | 0.165% | 0.213% | 0.156% | -0.125 to -0.020 |

Default fields loop 0.016 to 0.038% on `main`, and 0.009 to 0.025% with rule 3. Working routes do not move clearly with rule 3. Rules 4 and 6 (seeds 0-39 only) cost working routes on still deep fields: -1.0 points (-1.6 to -0.2) and -5.4 (-6.6 to -4.4).

**Delivery does not go up.** Rule 3 against `main`, same fields, flows and dead relay. Flows are seeds 0-39 and 80-199 at offset 0, and 40-79 at 5000. The dead relay is seeds 0-39 at offsets 0, 1000, 5000 and 9000. Intervals are over seeds.

| traffic | runs | delivered, `main` | delivered, rule 3 | change, points |
| --- | --- | --- | --- | --- |
| deep, still, 8 flows | 200 | 54.5% | 54.5% | -0.3 to +0.3 |
| deep, 20 m/s, 8 flows | 200 | 53.2% | 53.1% | -0.4 to +0.2 |
| 30 s after a relay dies, adverts alone | 156 | 81.6% | 81.1% | -1.3 to +0.3 |
| the same, keep-alives at 1000 ms | 156 | 82.8% | 82.7% | -1.0 to +0.9 |

**What the loops cost in packets.** Two radios naming each other seldom show up as a packet sent twice, because a relay does not hand a packet back to the radio it came from (design 62): it takes another path or drops it. So each packet was also checked on reaching a relay: was that relay's own next hop the radio it came from? On the eight `main` runs with the most of them this found 316 such arrivals, and the router's own trace of the same event 313.

| | deep, `main` | deep, rule 3 | dead relay, `main` | dead relay, rule 3 |
| --- | --- | --- | --- | --- |
| packets sent | 384,000 | 384,000 | 46,800 | 46,800 |
| met two radios naming each other | 482 | 229 | 62 | 23 |
| of those, delivered anyway | 140 | 49 | 30 | 12 |
| of those, not delivered | 342 | 180 | 32 | 11 |
| all packets sent twice by some radio (`looped`) | 356 | 341 | 42 | 42 |
| all packets dropped at a relay | 30 | 45 | 0 | 1 |

So on `main` this bug costs at most 342 of 384,000 packets on the deep fields, 0.09 points of delivery, and 0.07 points after a relay dies. That is a ceiling: 254 of the 342 were lost on the air on a later hop, where these fields lose nearly half of all packets anyway. Adding every other looped packet and relay drop, whatever its cause, gives 640 packets, 0.17 points. Rule 3 halves the packets that meet the loop, and the most that could win is too small to see in the delivery table.

Rule 1 gave the same delivery picture in an earlier run (deep fields on seeds 0-79 only), without the count above. Rule 2 was not run with traffic. Every field here has radios with one interface, and slow LoRa was not run.

**Cost if someone takes it up.** The remembered number, stored as four more bytes a route, already fails both size tests (`a_board_profile_engine_fits_a_board` and `embedded_router_size_is_pinned`).

Lowered to low because of that ceiling, not because the rules failed: worth reopening if loops are seen to cost packets, for instance on slow LoRa, where a looping packet also costs airtime. `STILL_LOOP_CEILING` stays where it is.

## Reasons for Scrapping

🤖 Proposed for Ben to decide. Merging the pull request accepts it.

**The bug.** With nothing moving, two neighbours sometimes each name the other as next hop, for up to 2 s, when a new round of adverts begins.

**What it costs.** At most 342 of 384,000 packets on the deep fields (0.09 points of delivery), and 0.07 points in the 30 s after a relay dies. Both are ceilings: most of those packets were later lost on the air, where these fields lose nearly half of everything.

**What was tried.** Five rules. The best halves the packets that meet a loop, and no more packets arrive. It also needs four more bytes a route, which fails both board size tests.

**Not measured.** Slow LoRa, where a looping packet also costs airtime, and radios with more than one interface.

**Reopen if** loops are seen to cost packets, on slow LoRa for instance. The rules and scripts are on `agent/routing/hold-across-rounds-measure` (`4d371c35`).

**Tests.** No `known_bug` test names this bean. `STILL_LOOP_CEILING` in `sim/tests/test_mobility_sweep.py` keeps its value, so a return of longer loops still fails. Its comment no longer promises that a fix will lower it.
