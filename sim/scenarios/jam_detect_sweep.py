"""Jam detection sweep: can a radio tell, from state its own router already
holds, that it is being jammed, rather than that a neighbour went away?
Roadmap 2.3's first question, asked before any model is trained for it.

A jammed receiver and a receiver whose neighbour powered off see the same
thing on one link: frames stop arriving. What differs is how many links do
it at once. A jammer beside a radio drowns *every* neighbour it hears; a
neighbour powering off silences one. So the signal here is the share of a
radio's neighbours it has not heard for a window (`silent_share`), read from
the router's own direct-path records: the age of the last OGM each neighbour
sent it (`Simulation.link_age_ms`, a `batman::NeighborStats` timestamp every
node holds). Nothing outside the router is used, so a detector built on it
works on a board as well as here.

**The detector** (`alarm`): a radio raises it when it holds direct records
for at least `MIN_NEIGHBOURS` neighbours and at least `threshold` of them
have been silent for `window_s`. Below two neighbours it never does: with
one neighbour, being jammed and that neighbour powering off silence exactly
the same set, and no rule over what the radio hears can tell them apart.

**The truth** (`denied_share`), from the geometry the router cannot see: of
the radio's usable neighbours (noiseless delivery at least `USABLE`), the
share whose mean signal at it does not beat the jammer's power there by the
capture margin (`interference.DEFAULT_CAPTURE_DB`), the same test the medium
applies to every frame. A sample is *jammed* when that share is at least
`JAMMED` (half), *partly jammed* when some but fewer are denied, and *clear*
otherwise. The detection rate is over jammed samples, the false-alarm rate
over clear ones; partly jammed radios (the target's neighbours, mostly) are
reported apart, since an alarm there is neither right nor wrong.

**Runs.** Each field (`randomise.draw_field` over `RANGES`, static radios)
runs three times from the same seed, with one radio picked from the seed
(`target_of`):

- `quiet`: nothing happens. Every alarm is a false one.
- `fail`: the target powers off at `EVENT_S`. Its neighbours lose one
  neighbour each; an alarm on any of them is a false one.
- `jam`: a `POWER_DBM` wideband jammer stands `BESIDE_M` from the target
  from `EVENT_S` for `EVENT_FOR_S`.

Every radio that is up is sampled every `SAMPLE_MS` from `WARMUP_S` to
`END_S`, and each sample is scored at every window in `WINDOWS_S` and every
threshold in `THRESHOLDS` (`score`). The detection delay
(`detection_delays`) is from the jammer switching on to the target's first
alarm; a target that never alarms during the jamming counts as missed.

**Results.** Seeds 0-39 of `RANGES` on each of four draws of the OGM schedule
(`--mac-offset` 0, 1000, 5000, 9000), radios on Trickle's default 200/2000 ms
schedule, a 5 dBm jammer, under design 50's arrival timing at the shared
segment's 10 ms default delay (`build_simulation`); 156,190 clear, 2,880
partly jammed and 4,040 jammed radio-samples a draw. A range is over the four
draws.

- *The jammed radio itself* (the target) raised the alarm on all 40 fields
  at every setting, about a window after the jammer started (median 5.0 s at
  a 5 s window with every neighbour silent; it can come up to one OGM
  interval sooner, since the silence starts at the last OGM heard before the
  jammer). It kept it up for 45-50% of the rest of the jamming
  (`target_hold`). That hold is of the direct-path record this sweep reads
  (`link_age_ms`), which ends when the record loses its direct path, not
  only when the neighbour goes silent; it is not the per-row time design 53
  §4.2's alarm will read, so it bounds that alarm's hold only loosely. The
  alarm drops when the router purges a silent
  neighbour's record (`batman::MAX_MISSED_OGMS` of its learned interval) and
  the radio is left holding fewer than two: every unalarmed target sample
  after its first alarm, on the first draw, held one record or none.
- *False alarms* at that setting: 5 to 15 of 156,190 clear samples (under
  0.01%). 2 to 4 are the target at the one sample on the instant the jammer
  switches off, when the label flips to clear before any frame could have
  arrived: a labelling boundary, not a detector error. At most four are on a
  quiet field.
- *How many neighbours a radio holds decides that.* With six neighbours,
  one powering off cannot silence them all, so the `fail` runs only test
  the discrimination on radios holding few records, and these fields are
  dense: the targets held 3 to 11 records before the event (median 5), and
  under 3% of clear samples are radios holding 2 or 3. In the power-off runs
  alone (`power_off_false_alarms_by_records`), the headline setting raised
  the alarm on 0 of 515 clear samples at 2 records, 8 of 5,180 at 3 (0.15%)
  and 0 of 205,283 at 4 or more, over the four draws. Under tick timing on
  the same build, 3 of 472 at 2 records, all in one draw. So how often a
  radio with two neighbours takes one powering off for a jammer is still not
  resolved here: too few such radios are drawn to size the problem on a
  sparse mesh.
- *Radios the jammer only partly drowns* are the hard case. Most jammed
  samples are the target's neighbours, which lose at least half their
  neighbours but still hear some. "Every neighbour silent" misses them:
  18-20% of jammed samples past the first window are caught. "Half silent"
  catches 31-34% of them, at 0.6-0.8% false alarms, mostly fading links;
  "three quarters" sits between (20-23%, under 0.1%). Shorter windows alarm
  sooner and false-alarm more: 3 s and half silent is 38-42% at 2.0-2.2%.
- *Timing and build.* Tick timing on the same build gives nearly the same
  table (hold 50-54%, every-neighbour-silent 20-21%, half silent 32-35% at
  0.7%). The figures this sweep first published (#299, 2026-12-11: hold
  80-91%, targets holding a median 8-9 records, half silent catching 69-75%)
  came from an older build of the sim and router, and the cause is not
  traced (wf-izsr). Candidates: #650's channel change (fewer marginal links
  heard, so fewer records), #502's echo ranking (a record may drop its
  direct path while the neighbour is still heard, which `link_age_ms` counts
  as gone), or another router change to record purging.

So the router already holds what a jammed-receiver alarm needs, and a
single rule gets the radio beside the jammer with almost no false alarms.
What a rule over silence cannot do is grade a partly drowned radio without
raising false alarms on fading links; that is the question for a learned
detector (roadmap 2.3), with this sweep's samples as its labelled data.

**Not modelled.** Radios are static: one that drives out of earshot of
everyone is indistinguishable from a jammed one by this signal, and is
arguably worth the same alarm. The jammer is continuous and wideband; a
reactive or partial-band one (`jam(reactive=...)`, `band=`) drowns only
some frames, which this sweep does not try. The medium is uncontended, so
collisions never silence a neighbour. Sparse meshes are barely sampled:
`RANGES` draws fields where most radios hear six or more neighbours, so a
LoRa chain, where a radio holds two, is where this rule is least tested;
by construction it is also where one neighbour powering off is most
likely to look like jamming.

Run: `uv run --group sim python sim/scenarios/jam_detect_sweep.py [--seeds N]
[--mac-offset N] [--jobs N] [--export DIR]`
"""

from __future__ import annotations

import dataclasses
import functools
import statistics
from collections import Counter
from collections.abc import Sequence
from random import Random

import wayfinder_py as wf
from wayfinder_sim.interference import DEFAULT_CAPTURE_DB, Jammer
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.randomise import ANTENNA_HEIGHT_M, FieldDraw, FieldRanges, draw_field
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.showcase import Headline, Showcase, write_showcase
from wayfinder_sim.sweep import arguments, run_over

RANGES = FieldRanges(
    tx_power_dbm=(14.0, 18.0),
    side_m=(800.0, 1500.0),
    delivery_steepness=(1.0, 1.0),
    mobile_fraction=(0.0, 0.0),
)
"""`jammer_sweep.RANGES`: a weaker radio over a wider square, so radios have
neighbours they cannot hear as well as ones they can, with every radio
static (see **Not modelled**)."""

KINDS = ("quiet", "fail", "jam")

POWER_DBM = 5.0
"""`jammer_sweep`'s weaker jammer, below the field's 14-18 dBm radios: the
case where only the radios near it are drowned, so a field has jammed,
partly jammed and clear radios at once."""

BESIDE_M = 5.0
"""How far east of the target the jammer stands."""

WARMUP_S = 25.0
"""When sampling starts: past `convergence_sweep`'s settled time on a
typical field, so every radio holds its neighbours' records."""

EVENT_S = 40.0
EVENT_FOR_S = 20.0
END_S = 70.0
"""The event (power-off or jammer) starts at `EVENT_S`; the jammer is on
for `EVENT_FOR_S`. The run goes on past it, so the sweep also sees whether
the alarm clears when the jammer stops."""

SAMPLE_MS = 500

WINDOWS_S = (3.0, 5.0, 8.0)
"""How long a neighbour must be silent to count: 1.5, 2.5 and 4 of the
default schedule's 2 s `i_max`."""

THRESHOLDS = (0.5, 0.75, 1.0)
"""The share of a radio's neighbours that must be silent to raise the alarm."""

DEFAULT_WINDOW_S = 5.0
DEFAULT_THRESHOLD = 1.0
"""The setting the headline numbers are about."""

MIN_NEIGHBOURS = 2
"""The fewest neighbours a radio must hold records for before it may alarm
(see the module docstring)."""

USABLE = 0.5
"""Noiseless delivery a link needs to count as a neighbour in the truth."""

JAMMED = 0.5
"""The share of usable neighbours denied at which a sample counts as
jammed."""

SEEDS = tuple(range(40))


@dataclasses.dataclass(frozen=True)
class Sample:
    """One radio at one instant of one run."""

    kind: str
    seed: int
    node: str
    t_s: float
    ages_ms: tuple[float, ...]
    """How long since the radio last heard each neighbour it holds a direct
    record for: what the router knows."""
    denied: float | None
    """`denied_share` at this instant: the truth. `None` when the radio has
    no usable neighbour."""
    target: bool
    """Whether this is the run's target radio."""

    @property
    def jammed(self) -> bool:
        """At least `JAMMED` of its usable neighbours are denied."""
        return self.denied is not None and self.denied >= JAMMED

    @property
    def partly(self) -> bool:
        """Some, but fewer than `JAMMED`, of its usable neighbours are
        denied."""
        return self.denied is not None and 0.0 < self.denied < JAMMED


def silent_share(ages_ms: Sequence[float], *, window_s: float) -> float | None:
    """The share of `ages_ms` (one per neighbour) older than `window_s`, or
    `None` for no neighbour. Heard exactly a window ago still counts as
    heard."""
    if not ages_ms:
        return None
    window_ms = window_s * 1000.0
    return sum(a > window_ms for a in ages_ms) / len(ages_ms)


def denied_share(
    neighbour_rssi_dbm: Sequence[float],
    *,
    interference_dbm: float | None,
    capture_db: float = DEFAULT_CAPTURE_DB,
) -> float | None:
    """The share of `neighbour_rssi_dbm` (each usable neighbour's mean signal
    at the radio) that fails to beat `interference_dbm` by `capture_db`, or
    `None` for no neighbour. No interference denies nothing."""
    if not neighbour_rssi_dbm:
        return None
    if interference_dbm is None:
        return 0.0
    denied = sum(r - interference_dbm < capture_db for r in neighbour_rssi_dbm)
    return denied / len(neighbour_rssi_dbm)


def alarm(neighbours: int, share: float | None, *, threshold: float) -> bool:
    """Whether a radio holding `neighbours` records, `share` of them silent,
    raises the alarm at `threshold`."""
    return neighbours >= MIN_NEIGHBOURS and share is not None and share >= threshold


def _alarmed(s: Sample, window_s: float, threshold: float) -> bool:
    return alarm(
        len(s.ages_ms),
        silent_share(s.ages_ms, window_s=window_s),
        threshold=threshold,
    )


def target_of(draw: FieldDraw) -> str:
    """The radio a run's event happens to, drawn from the field's seed."""
    return Random(f"{draw.seed}:target").choice(draw.names)


def _mean_rssi_dbm(draw: FieldDraw, a: Vec3, b: Vec3) -> float:
    radio = draw.radio
    return radio.tx_power_dbm + radio.rx_gain_dbi - radio.path_loss_db(a.distance_to(b))


def _observe(sim: Simulation, draw: FieldDraw, kind: str, target: str) -> list[Sample]:
    t_s = sim.env.now / 1000.0
    out = []
    for n in draw.names:
        if not sim.is_up(n):
            continue
        ages = tuple(
            age
            for m in draw.names
            if m != n and (age := sim.link_age_ms(n, m)) is not None
        )
        here = sim.position(n)
        rssi = [
            r
            for m in draw.names
            if m != n
            and sim.is_up(m)
            and draw.radio.delivery_probability(
                r := _mean_rssi_dbm(draw, here, sim.position(m))
            )
            >= USABLE
        ]
        denied = denied_share(rssi, interference_dbm=sim.interference_dbm(n))
        out.append(Sample(kind, draw.seed, n, t_s, ages, denied, n == target))
    return out


def build_simulation(draw: FieldDraw, *, mac_seed: MacSeed = None) -> Simulation:
    """A fresh run of `draw` on design 50's arrival timing, at the shared
    segment's 10 ms default transmit delay. `mac_seed` draws its OGM
    schedule (`FieldDraw.build_simulation`)."""
    return draw.build_simulation(mac_seed=mac_seed, timing="arrival")


def run_field(draw: FieldDraw, kind: str, *, mac_seed: MacSeed = None) -> list[Sample]:
    """Run `draw` once as `kind` (one of `KINDS`) and sample every radio
    that is up, every `SAMPLE_MS` from `WARMUP_S` to `END_S`. `mac_seed`
    draws the run's OGM schedule (`FieldDraw.build_simulation`)."""
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}")
    target = target_of(draw)
    sim = build_simulation(draw, mac_seed=mac_seed)
    if kind == "fail":
        sim.fail_node(target, at_s=EVENT_S)
    elif kind == "jam":
        at = draw.mobilities[draw.names.index(target)].position(EVENT_S)
        sim.add_jammer(
            Jammer(
                "jammer",
                mobility=Static(Vec3(at.x + BESIDE_M, at.y, ANTENNA_HEIGHT_M)),
                power_dbm=POWER_DBM,
                freq_hz=draw.radio.freq_hz,
                active=(EVENT_S, EVENT_S + EVENT_FOR_S),
            )
        )
    samples: list[Sample] = []

    def probe(s: Simulation) -> int:
        if s.env.now >= WARMUP_S * 1000.0:
            samples.extend(_observe(s, draw, kind, target))
        return 0

    sim.record("samples", probe)
    sim.run(until_s=END_S, sample_interval_ms=SAMPLE_MS)
    return samples


@dataclasses.dataclass(frozen=True)
class Score:
    """Every sample, scored at one window and threshold."""

    window_s: float
    threshold: float
    jammed: int
    caught: int
    """Jammed samples that raised the alarm."""
    early: int
    """Jammed samples less than `window_s` after the jammer switched on:
    the jamming alone cannot have silenced a neighbour for a whole window
    yet, so an alarm then rests partly on silence from before it (at most
    one OGM interval). Caught or not, they are left out of
    `late_detection_rate`."""
    early_caught: int
    too_few: int
    """Jammed samples on a radio holding fewer than `MIN_NEIGHBOURS`
    records, which the detector never alarms on: a radio with one neighbour,
    or one jammed long enough that its router purged the records of the
    neighbours it stopped hearing."""
    partly: int
    partly_alarmed: int
    clear: int
    false_alarms: dict[str, int]
    """Clear samples that raised the alarm, by run kind (kinds with none
    left out)."""

    @property
    def detection_rate(self) -> float:
        """Caught over jammed samples."""
        return self.caught / self.jammed if self.jammed else 0.0

    @property
    def late_detection_rate(self) -> float:
        """Caught over jammed samples, leaving out the `early` ones."""
        late = self.jammed - self.early
        return (self.caught - self.early_caught) / late if late else 0.0

    @property
    def false_alarm_rate(self) -> float:
        """False alarms over clear samples."""
        return sum(self.false_alarms.values()) / self.clear if self.clear else 0.0


def score(samples: Sequence[Sample], *, window_s: float, threshold: float) -> Score:
    """Score `samples` with the detector at `window_s` and `threshold`."""
    jammed = caught = early = early_caught = too_few = 0
    partly = partly_alarmed = clear = 0
    false_alarms: Counter[str] = Counter()
    for s in samples:
        hit = _alarmed(s, window_s, threshold)
        if s.jammed:
            jammed += 1
            caught += hit
            if s.kind == "jam" and EVENT_S <= s.t_s < EVENT_S + window_s:
                early += 1
                early_caught += hit
            too_few += len(s.ages_ms) < MIN_NEIGHBOURS
        elif s.partly:
            partly += 1
            partly_alarmed += hit
        else:
            clear += 1
            if hit:
                false_alarms[s.kind] += 1
    return Score(
        window_s=window_s,
        threshold=threshold,
        jammed=jammed,
        caught=caught,
        early=early,
        early_caught=early_caught,
        too_few=too_few,
        partly=partly,
        partly_alarmed=partly_alarmed,
        clear=clear,
        false_alarms=dict(false_alarms),
    )


RECORD_BUCKETS = ("0-1", "2", "3", "4+")
"""How `power_off_false_alarms_by_records` groups radios by the direct
records they hold. Below two the detector never alarms; at two or three one
neighbour powering off is a large share of what the radio hears, so that is
where the rule's discrimination is actually tested."""


def _records_bucket(records: int) -> str:
    if records < MIN_NEIGHBOURS:
        return "0-1"
    return str(records) if records < 4 else "4+"


def power_off_false_alarms_by_records(
    samples: Sequence[Sample], *, window_s: float, threshold: float
) -> dict[str, tuple[int, int]]:
    """The `fail` runs' clear samples split by how many direct records the
    radio holds (`RECORD_BUCKETS`): for each, `(false alarms, clear
    samples)`. Shows whether radios with few neighbours, the only ones a
    single neighbour powering off can fool, are fooled.

    Only `fail` runs count: they are the runs that test the discrimination.
    A `jam` target at the switch-off instant also alarms on few records, but
    only because its router purged the rest during the jam; that is a
    labelling boundary, not a sparse radio."""
    counts = {b: [0, 0] for b in RECORD_BUCKETS}
    for s in samples:
        if s.kind != "fail" or s.jammed or s.partly:
            continue
        c = counts[_records_bucket(len(s.ages_ms))]
        c[0] += _alarmed(s, window_s, threshold)
        c[1] += 1
    return {b: (fa, n) for b, (fa, n) in counts.items()}


def detection_delays(
    samples: Sequence[Sample], *, window_s: float, threshold: float
) -> list[float | None]:
    """For each `jam` run in `samples`, seconds from the jammer switching on
    to its target's first alarm while it is on, or `None` if it never
    alarmed then. One entry per run, in seed order."""
    runs: dict[int, float | None] = {}
    for s in sorted(samples, key=lambda s: (s.seed, s.t_s)):
        if s.kind != "jam" or not s.target:
            continue
        runs.setdefault(s.seed, None)
        if (
            runs[s.seed] is None
            and EVENT_S <= s.t_s < EVENT_S + EVENT_FOR_S
            and _alarmed(s, window_s, threshold)
        ):
            runs[s.seed] = s.t_s - EVENT_S
    return list(runs.values())


def target_hold(
    samples: Sequence[Sample], *, window_s: float, threshold: float
) -> float:
    """The share of the jamming the targets' alarms stayed up for: over
    every `jam` run's target samples from `window_s` after the jammer
    switched on until it switched off, the share that alarmed. 0 for no
    such sample."""
    held = [
        _alarmed(s, window_s, threshold)
        for s in samples
        if s.kind == "jam"
        and s.target
        and EVENT_S + window_s <= s.t_s < EVENT_S + EVENT_FOR_S
    ]
    return sum(held) / len(held) if held else 0.0


def _run_seed(seed: int, mac_offset: int) -> list[Sample]:
    draw = draw_field(seed, RANGES)
    return [
        sample
        for kind in KINDS
        for sample in run_field(draw, kind, mac_seed=seed + mac_offset)
    ]


def run_sweep(
    seeds: Sequence[int] = SEEDS, *, mac_offset: int = 0, jobs: int = 1
) -> list[Sample]:
    """Every kind of run on every field in `seeds`, each field on an OGM
    schedule of its own (`mac_seed = seed + mac_offset`)."""
    samples, _ = run_over(
        functools.partial(_run_seed, mac_offset=mac_offset), seeds, jobs=jobs
    )
    return samples


def _scores(samples: Sequence[Sample]) -> list[Score]:
    return [
        score(samples, window_s=w, threshold=th) for w in WINDOWS_S for th in THRESHOLDS
    ]


def _median(delays: Sequence[float | None]) -> float | None:
    found = [d for d in delays if d is not None]
    return statistics.median(found) if found else None


def _pct(x: float) -> str:
    return f"{100.0 * x:.1f}%"


def _fa(sc: Score, kind: str) -> int:
    return sc.false_alarms.get(kind, 0)


@dataclasses.dataclass(frozen=True)
class Setting:
    """One window and threshold, everything measured about it."""

    score: Score
    delays: list[float | None]
    """`detection_delays`: one per jam run."""
    hold: float
    """`target_hold`."""

    @property
    def median_delay_s(self) -> float | None:
        """Median delay over the runs whose target alarmed."""
        return _median(self.delays)

    @property
    def missed(self) -> int:
        """Jam runs whose target never alarmed while the jammer was on."""
        return sum(d is None for d in self.delays)


def settings(samples: Sequence[Sample]) -> list[Setting]:
    """Every window and threshold, scored over `samples`."""
    return [
        Setting(
            sc,
            detection_delays(samples, window_s=sc.window_s, threshold=sc.threshold),
            target_hold(samples, window_s=sc.window_s, threshold=sc.threshold),
        )
        for sc in _scores(samples)
    ]


def print_summary(samples: Sequence[Sample]) -> None:
    """The score table, with each setting's detection delay and hold."""
    print(
        "window  thresh  detected            late    early too_few"
        "  partly alarmed  false (quiet/fail/jam)        rate"
        "  delay med missed  hold"
    )
    for st in settings(samples):
        sc, med = st.score, st.median_delay_s
        print(
            f"{sc.window_s:>5.0f}s  {sc.threshold:>6.2f}"
            f"  {sc.caught:>5}/{sc.jammed:<5} {_pct(sc.detection_rate):>6}"
            f"  {_pct(sc.late_detection_rate):>6}  {sc.early:>5} {sc.too_few:>7}"
            f"  {sc.partly_alarmed:>5}/{sc.partly:<6}"
            f"   {_fa(sc, 'quiet'):>5}/{_fa(sc, 'fail'):>4}/{_fa(sc, 'jam'):>4}"
            f" of {sc.clear:<6} {_pct(sc.false_alarm_rate):>6}"
            f"  {'-' if med is None else f'{med:.1f}s':>8}"
            f"  {st.missed:>2}/{len(st.delays)}  {_pct(st.hold):>6}"
        )
    by = power_off_false_alarms_by_records(
        samples, window_s=DEFAULT_WINDOW_S, threshold=DEFAULT_THRESHOLD
    )
    print(
        f"\npower-off runs' false alarms by records held, "
        f"{DEFAULT_WINDOW_S:.0f}s window, "
        f"threshold {DEFAULT_THRESHOLD:.2f}:"
    )
    for b, (fa, n) in by.items():
        print(f"  {b:>3} records: {fa:>4} of {n:<7} clear samples")
    targets = _target_records(samples)
    if targets:
        print(
            f"targets' records before the event: {min(targets)} to {max(targets)}"
            f" (median {statistics.median(targets)})"
        )


def _target_records(samples: Sequence[Sample]) -> list[int]:
    """Direct records each `jam` run's target held at its last sample before
    the jammer switched on, in seed order."""
    last: dict[int, Sample] = {}
    for s in samples:
        if (
            s.kind == "jam"
            and s.target
            and s.t_s < EVENT_S
            and (s.seed not in last or s.t_s > last[s.seed].t_s)
        ):
            last[s.seed] = s
    return [len(last[k].ages_ms) for k in sorted(last)]


def showcase(samples: Sequence[Sample], *, seeds: int) -> Showcase:
    """The results page: the headline setting, then every setting's row."""
    rows = settings(samples)
    (st,) = [
        r
        for r in rows
        if r.score.window_s == DEFAULT_WINDOW_S
        and r.score.threshold == DEFAULT_THRESHOLD
    ]
    head, med = st.score, st.median_delay_s
    by = power_off_false_alarms_by_records(
        samples, window_s=DEFAULT_WINDOW_S, threshold=DEFAULT_THRESHOLD
    )
    fail_clear = sum(n for _, n in by.values()) or 1
    sparse_n = by["2"][1] + by["3"][1]
    sparse_fa = by["2"][0] + by["3"][0]
    targets = _target_records(samples)
    density = (
        f"The fields are dense: the jammed radios held "
        f"{min(targets)} to {max(targets)} neighbour records before the jammer "
        f"(median {statistics.median(targets)}). Only a radio holding 2 or 3 "
        "can be fooled by one neighbour powering off, and in the power-off runs "
        f"those are {sparse_n:,} of {fail_clear:,} clear samples "
        f"({_pct(sparse_n / fail_clear)}); {sparse_fa} of them raised the alarm "
        "at the headline setting. That is too little to size the problem on a "
        "sparse mesh, a LoRa chain say, where most radios hold two."
        if targets
        else ""
    )
    setting = f"{DEFAULT_WINDOW_S:.0f} s window, every neighbour silent"
    return Showcase(
        slug="jam-detect-sweep",
        title="Can a radio tell it is being jammed?",
        category="security",
        scenario="sim/scenarios/jam_detect_sweep.py",
        question=(
            "When a radio stops hearing its neighbours, can it tell a jammer beside "
            "it from a neighbour that powered off, using only what its router holds?"
        ),
        headlines=[
            Headline(
                "-" if med is None else f"{med:.1f} s",
                "median until the jammed radio raised the alarm",
                f"{setting}; missed on {st.missed} of {len(st.delays)} fields",
            ),
            Headline(
                _pct(st.hold),
                "of the jamming the alarm then stayed up for",
                f"{setting}; it falls once the router purges the silent records",
            ),
            Headline(
                f"{sum(head.false_alarms.values())} of {head.clear:,}",
                "clear radio-samples raised it",
                f"{setting}; quiet, power-off and jam runs together",
            ),
        ],
        summary=(
            "A jammer silences every neighbour a radio hears; a neighbour powering "
            "off silences one. Counting neighbours gone quiet tells them apart on a "
            "well-connected radio; with two or three neighbours, one powering off "
            "can look like jamming."
        ),
        method=(
            f"Each of {seeds} seeds draws a static field from wayfinder_sim.randomise "
            "(14 to 18 dBm radios over 0.8 to 1.5 km, all running the real router). "
            "Each field runs three times: nothing happens; one radio powers off at "
            f"{EVENT_S:.0f} s; a {POWER_DBM:.0f} dBm jammer stands {BESIDE_M:.0f} m from "
            f"that radio from {EVENT_S:.0f} s for {EVENT_FOR_S:.0f} s. Every "
            f"{SAMPLE_MS} ms each radio reports how long since it last heard each "
            "neighbour it holds a record for. It alarms when it holds at least "
            f"{MIN_NEIGHBOURS} and the threshold share have been silent for the window. "
            "The truth comes from the geometry: a radio is jammed when at least half "
            "of its usable neighbours' signals no longer beat the jammer by the "
            f"{DEFAULT_CAPTURE_DB:.0f} dB capture margin. Partly jammed radios are "
            f"counted apart. {density}"
        ),
        charts=[],
        table=[
            [
                "window (s)",
                "threshold",
                "jammed samples alarmed",
                "after the first window",
                "too few records",
                "partly jammed alarmed",
                "false alarms",
                "false-alarm rate",
                "median delay (s)",
                "fields missed",
                "target alarm held",
            ]
        ]
        + [
            [
                r.score.window_s,
                r.score.threshold,
                f"{r.score.caught}/{r.score.jammed}",
                _pct(r.score.late_detection_rate),
                r.score.too_few,
                f"{r.score.partly_alarmed}/{r.score.partly}",
                f"{sum(r.score.false_alarms.values())}/{r.score.clear}",
                _pct(r.score.false_alarm_rate),
                "-" if r.median_delay_s is None else round(r.median_delay_s, 1),
                r.missed,
                _pct(r.hold),
            ]
            for r in rows
        ],
        params={
            "seeds": seeds,
            "power_dbm": POWER_DBM,
            "windows_s": list(WINDOWS_S),
            "thresholds": list(THRESHOLDS),
            "sample_ms": SAMPLE_MS,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    args = arguments(__doc__, seeds=len(SEEDS)).parse_args(argv)
    wf.init_tracing()

    samples = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    print_summary(samples)
    if args.export:
        path = write_showcase(showcase(samples, seeds=args.seeds), args.export)
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
