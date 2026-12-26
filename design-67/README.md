# Twenty buoys: one elected bridge, or all of them live?

Prototype for the follow-up to design 65 (bean `wf-qqos`). Runs on the simulator
of PR 579 (`f4890013`): `python buoys.py ARM EVENT SEED [options]`, see the
docstring. `out.jsonl` has every run, `results.txt` is `table.py` over it,
`jobs*` the runs made (8 seeds for events, 6 for the options).

Scene: 20 buoys on a 5 by 4 grid, 3 km apart. They hear their neighbours on both
sides (air 4.2 km, sound about 3.5 km), not each other all at once. 12 subs, a base
on shore, 6 drones. Readings every minute, instructions every 290 s.

Limits:
- Acoustic model of PR 579: no echoes, no acoustic driver exists.
- What a buoy adds to its adverts is carried for free (a few bytes in reality;
  the per-sub list on the air side is bigger). Notices and VRRP messages are real
  frames and are paid for.
- VRRP is a model of RFC 5798 timers, not keepalived. The most central buoy was
  preferred, which is the best case for it. ARP is a repeated announcement.
- `buoys=1` failed on 4 of 6 seeds (nothing crossed) and says nothing useful: a
  lone buoy is out of the base's radio range. Left out of the conclusions.
- `active+d` was put together after seeing the other arms, and run on the same seeds.

## Second round: fresh seeds, extra bytes, forged notices

`out2.jsonl` (`results-fresh-seeds.txt`), seeds 100 to 107, which nothing above used.
`jobs5` to `jobs7`. The recommended set is
`active+d ... norelay=1 ret=relay bytes=1 hint=1`, with `guard=1` in the last runs
(the same results for a single death). `bytes=1` puts a real record in the adverts:
6 bytes at sea, 4 plus 5 per sub in the air. The address and twin MAC of design 67 §3.1
(10 more bytes) are not in it. `forge`, `forge1` and `noise` are a sub that lies about
all buoys, about the busiest one, or sends as many messages that nobody acts on.
`jobs4` (first-round seeds) tried `ret=relay`.

## Third round: the design as written, after the first review

`out3.jsonl` (`results-as-written.txt`, made by `stats.py`), seeds 200 to 207, unused before.
`jobs8` and `jobs9`. This is design 67's §4 table. `spec=1` and `spec=2` are the design with
its real record sizes, all relays kept (no `norelay`), the speaker chosen by a wait, notices
of an advert's size sent 20 s apart, and one notice in force per speaker. `spec=2` also ends a
notice at the next advert that arrives, whatever sequence number the notice named, and spreads the waits wider.
`mute`: the busiest buoy dies while a liar names three live ones every minute.
