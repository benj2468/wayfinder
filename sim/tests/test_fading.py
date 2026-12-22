"""`wayfinder_sim.fading`: shadowing that belongs to a place and multipath that
belongs to an instant, each held to the published statistics it claims."""

from __future__ import annotations

import dataclasses
import math
from itertools import pairwise
from random import Random
from statistics import fmean, pstdev

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import (
    Channel,
    EarthOccluded,
    FreeSpacePathLoss,
    TerrainMasked,
    average_delivery,
    with_gain,
)
from wayfinder_sim.fading import (
    OPEN_ROAD,
    PRESETS,
    STREET,
    Faded,
    Fading,
)
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.randomise import FadingRanges, FieldRanges, TrafficRanges, draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.terrain import FlatGround

RADIO = FreeSpacePathLoss(noise_sigma_db=0.0)
A, B = Vec3(0.0, 0.0, 2.0), Vec3(300.0, 40.0, 2.0)
SHADOW = Fading(shadow_sigma_db=6.0, shadow_distance_m=20.0, rician_k_db=None)
RAYLEIGH = Fading(shadow_sigma_db=0.0, rician_k_db=-math.inf)
WAVELENGTH_M = 299_792_458.0 / RADIO.freq_hz


def moved(p: Vec3, dx: float) -> Vec3:
    return Vec3(p.x + dx, p.y, p.z)


def rssi_dbm(channel: Channel, t_s: float = 0.0) -> int:
    rssi = channel.evaluate(A, B, t_s, Random(0)).metrics.rssi_dbm
    assert rssi is not None
    return rssi


def correlation(xs: list[float], ys: list[float]) -> float:
    mx, my = fmean(xs), fmean(ys)
    cov = fmean((x - mx) * (y - my) for x, y in zip(xs, ys))
    return cov / (pstdev(xs) * pstdev(ys))


# --- shadowing ---------------------------------------------------------------


def shadows(tx: Vec3, rx: Vec3, seeds: int = 3000) -> list[float]:
    return [Faded(RADIO, SHADOW, seed=s).shadow_db(tx, rx) for s in range(seeds)]


@pytest.mark.parametrize("rx", [B, moved(A, 5.0)], ids=["far", "next door"])
def test_shadowing_has_the_spread_asked_for_at_any_range(rx):
    xs = shadows(A, rx)
    assert fmean(xs) == pytest.approx(0.0, abs=0.35)
    assert pstdev(xs) == pytest.approx(6.0, rel=0.05)
    # Gaussian in dB: about a sixth of links are worse than one sigma.
    assert sum(x < -6.0 for x in xs) / len(xs) == pytest.approx(0.159, abs=0.02)


@pytest.mark.parametrize("dx", [5.0, 20.0, 40.0])
def test_shadowing_decorrelates_exponentially_as_one_end_moves(dx):
    r = correlation(shadows(A, B), shadows(A, moved(B, dx)))
    assert r == pytest.approx(math.exp(-dx / 20.0), abs=0.05)


def test_moving_both_ends_decorrelates_by_the_product():
    r = correlation(shadows(A, B), shadows(moved(A, -10.0), moved(B, 10.0)))
    assert r == pytest.approx(math.exp(-20.0 / 20.0), abs=0.05)


def test_shadowing_stays_put():
    link = Faded(RADIO, SHADOW, seed=4)
    first = link.evaluate(A, B, 0.0, Random(1))
    later = link.evaluate(A, B, 500.0, Random(2))
    assert first.metrics.rssi_dbm == later.metrics.rssi_dbm


# --- multipath ---------------------------------------------------------------


def powers(fading: Fading, seeds: int = 3000, dx: float = 0.0, t_s: float = 0.0):
    return [
        10.0 ** (Faded(RADIO, fading, seed=s).multipath_db(A, moved(B, dx), t_s) / 10.0)
        for s in range(seeds)
    ]


def test_with_no_direct_path_the_power_is_rayleigh():
    xs = powers(RAYLEIGH)
    assert fmean(xs) == pytest.approx(1.0, abs=0.06)
    # P(power < x) = 1 - exp(-x).
    for level in (0.1, 0.5, 2.0):
        below = sum(x < level for x in xs) / len(xs)
        assert below == pytest.approx(1.0 - math.exp(-level), abs=0.025)


def test_a_direct_path_makes_deep_fades_rare():
    strong = powers(dataclasses.replace(RAYLEIGH, rician_k_db=9.0))
    assert fmean(strong) == pytest.approx(1.0, abs=0.03)
    # Var(power) = (1 + 2K) / (1 + K)^2.
    k = 10**0.9
    assert pstdev(strong) == pytest.approx(math.sqrt(1 + 2 * k) / (1 + k), rel=0.06)
    assert sum(x < 0.1 for x in strong) < 10


def test_multipath_decorrelates_within_a_wavelength():
    here = powers(RAYLEIGH)
    # Clarke: the power correlation is J0(2 pi d / wavelength)^2, and
    # J0(pi / 2) = 0.472.
    quarter = correlation(here, powers(RAYLEIGH, dx=WAVELENGTH_M / 4))
    assert quarter == pytest.approx(0.472**2, abs=0.06)
    assert abs(correlation(here, powers(RAYLEIGH, dx=20 * WAVELENGTH_M))) < 0.08


def test_a_drive_crosses_deep_fades_as_often_as_rice_predicts():
    # Rice: a level rho below the mean amplitude is crossed downwards
    # sqrt(2 pi) rho exp(-rho^2) times per wavelength driven, and each fade
    # lasts (exp(rho^2) - 1) / (sqrt(2 pi) rho) wavelengths.
    rho, step, length = 0.3162, 0.02, 60.0
    crossings, below, samples = 0, 0, 0
    for seed in range(12):
        link = Faded(RADIO, RAYLEIGH, seed=seed)
        n = round(length / step)
        faded = [
            link.multipath_db(A, moved(B, i * step * WAVELENGTH_M), 0.0) < -10.0
            for i in range(n)
        ]
        crossings += sum(b and not a for a, b in pairwise(faded))
        below += sum(faded)
        samples += n
    rate = crossings / (samples * step)
    assert rate == pytest.approx(
        math.sqrt(2 * math.pi) * rho * math.exp(-(rho**2)), rel=0.12
    )
    assert below * step / crossings == pytest.approx(
        (math.exp(rho**2) - 1) / (math.sqrt(2 * math.pi) * rho), rel=0.12
    )


def test_a_still_link_fades_only_as_fast_as_its_surroundings_move():
    frozen = Faded(RADIO, dataclasses.replace(RAYLEIGH, scatter_speed_m_s=0.0), seed=1)
    assert frozen.multipath_db(A, B, 0.0) == frozen.multipath_db(A, B, 900.0)
    stirred = dataclasses.replace(RAYLEIGH, scatter_speed_m_s=0.1)
    now = powers(stirred)
    # Correlation exp(-(2 pi v t / wavelength)^2): a resend 1 ms later meets
    # the same fade, and one a second later does not.
    assert correlation(now, powers(stirred, t_s=0.001)) > 0.999
    t_s = WAVELENGTH_M / (2 * math.pi * 0.1) * 0.7
    assert correlation(now, powers(stirred, t_s=t_s)) == pytest.approx(
        math.exp(-0.49), abs=0.06
    )
    assert abs(correlation(now, powers(stirred, t_s=1.0))) < 0.08


# --- as a channel ------------------------------------------------------------


@pytest.mark.parametrize("fading", PRESETS.values(), ids=PRESETS.keys())
def test_a_link_is_the_same_in_both_directions(fading):
    link = Faded(RADIO, fading, seed=3)
    assert link.shadow_db(A, B) == pytest.approx(link.shadow_db(B, A))
    assert link.multipath_db(A, B, 7.0) == pytest.approx(link.multipath_db(B, A, 7.0))


def test_the_seed_decides_the_place():
    assert Faded(RADIO, STREET, seed=1) == Faded(RADIO, STREET, seed=1)
    one, same, other = (Faded(RADIO, STREET, seed=s) for s in (1, 1, 2))
    assert one.shadow_db(A, B) == same.shadow_db(A, B) != other.shadow_db(A, B)


def test_the_fade_reaches_everything_the_frame_reports():
    link = Faded(RADIO, STREET, seed=5)
    faded = link.evaluate(A, B, 3.0, Random(0))
    change = link.shadow_db(A, B) + link.multipath_db(A, B, 3.0)
    rssi = rssi_dbm(RADIO) + change
    assert faded.metrics.rssi_dbm == round(rssi)
    assert faded.metrics.quality == RADIO.quality(rssi)
    assert faded.delivery_probability == RADIO.delivery_probability(rssi)


def test_it_draws_nothing_of_its_own_from_the_frames_stream():
    plain, faded = Random(9), Random(9)
    RADIO.evaluate(A, B, 0.0, plain)
    Faded(RADIO, STREET, seed=5).evaluate(A, B, 0.0, faded)
    assert plain.random() == faded.random()


def test_the_radios_own_cutoff_still_holds():
    link = Faded(dataclasses.replace(RADIO, max_range_m=100.0), STREET, seed=5)
    assert link.evaluate(A, B, 0.0, Random(0)).delivery_probability == 0.0
    assert link.average_delivery(A, B) == 0.0


def test_terrain_and_the_horizon_wrap_a_fading_radio():
    link = Faded(RADIO, STREET, seed=5)
    for wrapped in (TerrainMasked(link, FlatGround(-500.0)), EarthOccluded(link)):
        assert rssi_dbm(wrapped, 3.0) == rssi_dbm(link, 3.0)


def test_a_bigger_antenna_sees_the_same_fade():
    link = Faded(RADIO, STREET, seed=5)
    louder = with_gain(link, 6.0)
    assert isinstance(louder, Faded)
    assert louder.shadow_db(A, B) == link.shadow_db(A, B)
    assert rssi_dbm(louder) - rssi_dbm(link) == 6


@pytest.mark.parametrize("k_db", [None, 9.0, -math.inf])
def test_average_delivery_is_what_a_long_run_of_frames_sees(k_db):
    fading = Fading(4.0, 20.0, rician_k_db=k_db, scatter_speed_m_s=0.5)
    link = Faded(RADIO, fading, seed=11)
    far = Vec3(520.0, 40.0, 2.0)
    seen = fmean(
        link.evaluate(A, far, 3.7 * i, Random(i)).delivery_probability
        for i in range(4000)
    )
    assert link.average_delivery(A, far) == pytest.approx(seen, abs=0.03)


@pytest.mark.parametrize(
    "bad",
    [
        {"shadow_sigma_db": -1.0},
        {"shadow_distance_m": 0.0},
        {"scatter_speed_m_s": -0.1},
        {"rician_k_db": math.nan},
    ],
)
def test_settings_that_mean_nothing_are_refused(bad):
    with pytest.raises(ValueError, match=next(iter(bad))):
        dataclasses.replace(OPEN_ROAD, **bad)


# --- in a simulation ---------------------------------------------------------


def test_reruns_with_other_dice_keep_the_same_shadows():
    def rssi(delivery_seed: int) -> float | None:
        nodes = [Node("a", Static(A)), Node("b", Static(B))]
        link = Link(("a", "b"), Faded(RADIO, SHADOW, seed=2))
        sim = Simulation(nodes, [link], seed=0, delivery_seed=delivery_seed)
        return sim.sample_channel("a", "b").metrics.rssi_dbm

    assert rssi(1) == rssi(2)


# --- drawn from a seed -------------------------------------------------------

SEEDS = range(15)


def test_a_field_without_fading_is_unchanged_by_the_option():
    for seed in SEEDS:
        assert isinstance(draw_field(seed).radio, FreeSpacePathLoss)
        off = draw_field(seed, fading=None)
        assert off == draw_field(seed)


def test_a_faded_field_draws_each_setting_from_its_range():
    ranges = FadingRanges()
    drawn = [draw_field(s, fading=ranges).radio for s in SEEDS]
    assert len(set(drawn)) == len(drawn)
    for radio in drawn:
        assert isinstance(radio, Faded)
        for f in dataclasses.fields(ranges):
            lo, hi = getattr(ranges, f.name)
            assert lo <= getattr(radio.fading, f.name) <= hi


def test_a_faded_field_keeps_the_radios_and_power_of_the_plain_one():
    for seed in SEEDS:
        plain, faded = draw_field(seed), draw_field(seed, fading=FadingRanges())
        assert isinstance(faded.radio, Faded)
        assert faded.radio.base == plain.radio
        assert faded.names == plain.names and faded.side_m == plain.side_m


def test_a_faded_field_is_reproducible_and_starts_connected():
    for seed in SEEDS:
        field = draw_field(seed, fading=FadingRanges())
        assert field == draw_field(seed, fading=FadingRanges())
        assert field.connected_at(0.0)


def test_the_planners_view_includes_the_shadows():
    field = draw_field(
        3, FieldRanges(mobile_fraction=(0.0, 0.0)), fading=FadingRanges()
    )
    assert isinstance(field.radio, Faded)
    a, b = field.names[:2]
    at = [m.position(0.0) for m in field.mobilities]
    assert field.delivery_at(a, b, 0.0) == field.radio.average_delivery(at[0], at[1])


def test_a_faded_field_runs_with_traffic():
    sim = draw_field(
        2, fading=FadingRanges(), traffic=TrafficRanges()
    ).build_simulation()
    sim.run(until_s=30.0)
    assert any(f.received for f in sim.flows)


@pytest.mark.parametrize("ground_m", [-500.0, 1.5])
def test_a_masked_fade_averages_its_echoes_away_too(ground_m):
    """Terrain sits on top of the fade. Averaging frames of one instant there
    would keep that instant's echo."""
    fading = Fading(4.0, 20.0, rician_k_db=0.0, scatter_speed_m_s=0.5)
    link = TerrainMasked(Faded(RADIO, fading, seed=11), FlatGround(ground_m))
    assert (link.excess_loss_db(A, B) > 0.0) == (ground_m > 0.0)
    seen = fmean(
        link.evaluate(A, B, 3.7 * i, Random(i)).delivery_probability
        for i in range(4000)
    )
    assert 0.05 < seen < 0.98
    assert average_delivery(link, A, B, 0.0, Random(0)) == pytest.approx(seen, abs=0.03)


def test_nothing_is_delivered_on_average_below_the_horizon():
    link = Faded(RADIO, STREET, seed=5)
    over = Vec3(0.0, 0.0, -13_000_000.0)
    assert average_delivery(EarthOccluded(link), A, over, 0.0, Random(0)) == 0.0
    assert average_delivery(
        EarthOccluded(link), A, B, 0.0, Random(0)
    ) == link.average_delivery(A, B)
