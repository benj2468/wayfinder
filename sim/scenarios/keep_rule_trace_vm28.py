"""wf-vm28, not for merging: where seed 14's to-HQ packets die (hog:4:1, 40 radios)
and what the dropping relay held. Run from sim/ with WF_KEEP_RULE and WF_SLOTS
set, as keep_rule.py."""

import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import wayfinder_py as wf
from scale import HQ, MEASURE_S, STREAM_HZ, WARMUP_S, build_simulation

n, seed = 40, 14
wf.take_evictions()
sim, names = build_simulation(n, seed)
hog = names[1]
end_s = WARMUP_S + MEASURE_S
flows = [
    sim.stream(m, HQ, rate_hz=STREAM_HZ, start_s=WARMUP_S, duration_s=end_s - WARMUP_S)
    for m in names[1:]
    if m != hog
]
for m in names:
    if m != hog:
        sim.stream(hog, m, rate_hz=4.0, start_s=WARMUP_S, duration_s=end_s - WARMUP_S)
sim.run(until_s=WARMUP_S, sample_interval_ms=500)
# sample each node's next hop to HQ every 0.5 s
samples = {}
t = WARMUP_S
while t < end_s + 2.0:
    t += 0.5
    sim.run(until_s=t, sample_interval_ms=5000)
    samples[round(t, 1)] = {m: sim.next_hop(m, HQ) for m in names[1:]}
ev = [e for e in wf.take_evictions() if e[1] >= WARMUP_S * 1000]
mac2n = {bytes(sim.mac(m).bytes): m for m in names}
drops = collections.Counter()
drop_norte = collections.Counter()
dtimes = collections.defaultdict(list)
for f in flows:
    for seq, ts in f.sent:
        if ts < WARMUP_S or f.fate(seq) != "dropped_at_relay":
            continue
        h = f.last_hop(seq)
        drops[h.to] += 1
        key = round(int(h.t_s * 2) / 2 + 0.5, 1)
        nh = samples.get(key, {}).get(h.to)
        if nh is None:
            drop_norte[h.to] += 1
        dtimes[h.to].append(round(h.t_s, 1))
print(
    json.dumps(
        {
            "rule": os.environ.get("WF_KEEP_RULE"),
            "dropped": sum(drops.values()),
            "by_relay": drops.most_common(8),
            "of_which_no_next_hop_at_next_sample": drop_norte.most_common(8),
            "drop_time_ranges": {
                r: (min(v), max(v), len(v)) for r, v in dtimes.items() if len(v) > 10
            },
            "hq_evictions": [
                (mac2n.get(bytes(e[0])), e[1], e[3], e[4], e[5], e[6])
                for e in ev
                if bytes(e[2]) == bytes(sim.mac(HQ).bytes)
            ],
            "evictions_at_top_droppers": {
                r: collections.Counter(
                    mac2n.get(bytes(e[2])) for e in ev if mac2n.get(bytes(e[0])) == r
                ).most_common(6)
                for r, _ in drops.most_common(3)
            },
            "evictions_per_top_dropper": {
                r: sum(1 for e in ev if mac2n.get(bytes(e[0])) == r)
                for r, _ in drops.most_common(5)
            },
            "hog": hog,
            "nh_of_top_droppers": {
                r: collections.Counter(s[r] for s in samples.values()).most_common(5)
                for r, _ in drops.most_common(3)
            },
        },
        default=str,
    )
)
