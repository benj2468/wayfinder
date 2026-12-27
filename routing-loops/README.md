# Routing loops (wf-f4yk, wf-laeb) and lost revocations (wf-rwt8)

Simulation only, not for merging. Paths are the container's.

- `loop_patch.py`: turns `main` at `b480ab2a` into one wheel with switchable rules (`LOOPRULE`): 1 drop a packet that comes back, 2 drop it and leave the route, 3 leave the route and send it on, 4 only count.
- `crowd.py LAYOUT SEED`: 30 radios that all send to one. `rescue.py LAYOUT SEED OFFSET`: `valley_rescue.py`. `base`/`rbase` are today's code (rule 4), `*.rules` rules 1 to 3 on the runs that loop, `*.real` the code of PR 622 with a memory of 16 and 8 packets.
- `all.py`: how long a jammed LoRa node lacks a revocation, 1,000 runs per jammer (PR 623).
- `weak.py`, `weak_cmp.py`, `weak.jsonl`: wf-wkph, `main` (`wk0`) against PR 622 (`wk1`).
