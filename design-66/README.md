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
