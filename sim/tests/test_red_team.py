"""The red-team scenario, run as a test.

``sim/scenarios/red_team.py`` is a report generator rather than a test module:
its attacks print a verdict instead of asserting one, and pytest does not
collect it (it is a plain script under ``sim/scenarios/``, not a ``test_*.py``).
That leaves the script itself uncovered even though the guarantees it probes
are pinned elsewhere — it drives a wide slice of the simulator's API (forgery,
injection, wiretaps, revocation, flooding), so it is the first thing to break
when that API moves, and nothing would notice until someone ran it by hand.

What is asserted here is the *report*: that every attack still runs to a
verdict, and that each verdict matches the baseline recorded in
``docs/design/implemented/09-mesh-auth-gaps.md``. A newly-succeeding attack fails the
suite — and so does a fix, which is the point: closing a gap should flip the
verdict, the doc and this baseline in one change.

The individual guarantees behind the verdicts stay in ``test_security.py`` and
``test_adversary.py``; this file deliberately does not restate them.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import sys
from pathlib import Path

import pytest
from wayfinder_sim.medium import LoRaPhy

_SCENARIO = Path(__file__).resolve().parents[1] / "scenarios" / "red_team.py"


def _load_scenario():
    """Import ``red_team.py`` by path.

    The scenarios are standalone scripts, not part of the ``wayfinder_sim``
    package, so there is no module path to import them by. The module goes into
    ``sys.modules`` before it is executed because ``@dataclasses.dataclass``
    resolves a class's annotations through its own module entry, which does not
    exist yet for a module loaded this way. Its directory goes on the path
    because it imports a sibling scenario (`chosen_flow`).
    """
    sys.path.insert(0, str(_SCENARIO.parent))
    spec = importlib.util.spec_from_file_location("red_team_scenario", _SCENARIO)
    assert spec is not None and spec.loader is not None, _SCENARIO
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


red_team = _load_scenario()

BASELINE = {
    "attack_unauthenticated_joiner": red_team.HELD,
    "attack_foreign_mesh": red_team.HELD,
    "attack_forged_ogm": red_team.HELD,
    "attack_revocation": red_team.HELD,
    "attack_flood": red_team.HELD,
    "attack_passive_eavesdrop": red_team.BY_DESIGN,
    "attack_expired_credential": red_team.HELD,
    "attack_ogm_replay": red_team.HELD,
    "attack_ogm_replay_hijacks_local_traffic": red_team.HELD,
    "attack_forged_challenge_response_flood": red_team.HELD,
    "attack_challenge_response_replay": red_team.HELD,
    "attack_broadcast_addressed_challenge": red_team.HELD,
    "attack_unauthenticated_relay": red_team.HELD,
    "attack_ca_misissuance": red_team.HELD,
    "attack_compromised_root_takes_a_live_members_address": red_team.HELD,
    "attack_squat_a_lapsed_members_address": red_team.HELD,
    "attack_agreement_key_theft_via_address_binding": red_team.HELD,
    "attack_proof_starvation_by_neighbour_count": red_team.HELD,
    # --- 2026-08 sweep: certificate issuance / identity / enrollment ---
    "attack_reserved_address_originator": red_team.HELD,
    "attack_misissued_cert_overwrites_live_member": red_team.HELD,
    "attack_unbounded_validity_window": red_team.BY_DESIGN,
    "attack_degenerate_validity_window": red_team.HELD,
    "attack_fail_open_bridge_containment": red_team.HELD,
    # --- 2026-08 sweep: directed data plane / pairwise trailer ---
    "attack_multicast_addressed_directed_delivery": red_team.HELD,
    "attack_injected_directed_laundered_by_relay": red_team.HELD,
    "attack_directed_unicast_replay": red_team.HELD,
    "attack_cross_pair_tag_forgery": red_team.HELD,
    "attack_directed_frame_parsing_robustness": red_team.HELD,
    # --- 2026-08 sweep: next-hop proof protocol ---
    "attack_unicast_addressed_challenge_reflection": red_team.HELD,
    "attack_forged_response_reaches_proof_handler": red_team.HELD,
    "attack_challenge_nonce_is_unpredictable": red_team.HELD,
    "attack_captured_challenge_replayed": red_team.HELD,
    "attack_replayed_proof_after_restart": red_team.HELD,  # design 51 (wf-qnp6)
    "attack_proof_survives_key_eviction_window": red_team.HELD,
    # --- 2026-08 sweep: revocation as a weapon ---
    "attack_forged_self_revocation_killswitch": red_team.HELD,
    "attack_self_revocation_replay_after_reenrollment": red_team.HELD,
    "attack_self_revocation_same_second_tie": red_team.BY_DESIGN,
    "attack_foreign_root_revokes_member": red_team.HELD,
    "attack_forged_revocation_flood_evicts_genuine": red_team.HELD,
    "attack_stale_revocation_denies_readmission": red_team.HELD,
    # --- 2026-08 sweep: OGM semantics / routing engine ---
    "attack_ogm_seqno_highwater_jam": red_team.HELD,
    "attack_broadcast_seqno_blackhole": red_team.HELD,
    "attack_broadcast_seqno_in_window_jump": red_team.HELD,
    "attack_broadcast_resync_hijack": red_team.HELD,
    "attack_broadcast_evict_then_reseed": red_team.HELD,
    "attack_broadcast_dedup_table_exhaustion": red_team.HELD,
    "attack_relayed_tq_inflation": red_team.HELD,
    # --- relay attacks: no keys, no forging --- (wf-121, design 36)
    "attack_wormhole_blackhole": red_team.HELD,
    "attack_wormhole_repeats_many_members": red_team.HELD,
    "attack_wormhole_poses_as_the_only_way": red_team.HELD,
    "attack_wormhole_greyhole": red_team.BY_DESIGN,
    "attack_wormhole_heard_by_two_members": red_team.HELD,
    "attack_wormhole_overhears_two_members": red_team.HELD,
    "attack_wormhole_beside_lossy_links": red_team.GAP,  # wf-7acx
    "attack_wormhole_forges_a_route_given_up": red_team.HELD,  # design 73 step 2
    "attack_wormhole_forges_a_route_that_says_nothing": red_team.HELD,  # design 73 step 2
    "attack_wormhole_beside_a_medium_path": red_team.HELD,  # design 73 step 1
    "attack_wormhole_joins_the_honest_way_twice": red_team.GAP,  # wf-rjwp
    # --- an outsider on the air: no node, no link, only a position (#148) ---
    "attack_outsider_from_range_forges_nothing": red_team.HELD,
    "attack_outsider_from_range_spends_airtime": red_team.BY_DESIGN,
    "attack_outsider_from_range_buys_cert_requests": red_team.HELD,  # #194
    "attack_outsider_from_range_names_fresh_originators": red_team.HELD,  # #197, design 39
    # --- an outsider who only jams: no frame sent, no key held ---
    "attack_jammed_through_the_revocation_flood": red_team.HELD,  # design 68
    "attack_reactively_jammed_revocation_flood_on_lora": red_team.HELD,  # design 68
    "attack_pulse_jammed_revocation_flood_on_lora": red_team.HELD,  # design 68
    "attack_spread_jammed_revocation_flood_on_hopping_lora": red_team.HELD,  # design 68
    "attack_replayed_ogms_keep_revocations_on_the_air": red_team.HELD,  # design 68 §6
    # --- a captured member: genuine keys, misbehaving firmware (§8.15) ---
    "attack_insider_selective_forwarding": red_team.HELD,  # design 71
    "attack_insider_goes_silent": red_team.HELD,
    "attack_insider_holds_every_frame": red_team.GAP,
    # --- the same member against delivery reports (design 46, §8.16) ---
    "attack_insider_drops_where_nothing_is_tracked": red_team.GAP,
    "attack_insider_forwards_junk": red_team.HELD,
    "attack_insider_replays_over_its_dropping": red_team.HELD,
    "attack_insider_drops_delivery_reports": red_team.BY_DESIGN,
    "attack_insider_holds_every_delivery_row": red_team.BY_DESIGN,
    "attack_insider_takes_a_chosen_flow": red_team.GAP,  # wf-c8vn, design 71 §5
    "attack_insider_replays_a_packet_to_the_host": red_team.GAP,  # wf-7yh3
}
"""Expected verdict per attack — the baseline the ``09-mesh-auth-gaps.md`` design
doc records. A newly-succeeding attack (or a fix that closes a gap) must flip the
verdict here, in the report, and in the doc together."""


@pytest.mark.parametrize("attack", red_team.ATTACKS, ids=lambda a: a.__name__)
def test_each_attack_reaches_its_recorded_verdict(attack):
    finding = attack()
    assert finding.verdict == BASELINE[attack.__name__], finding.detail


def test_the_baseline_covers_every_attack():
    assert {attack.__name__ for attack in red_team.ATTACKS} == set(BASELINE)


def test_the_report_renders_every_finding(capsys):
    findings = [
        red_team.Finding("Held one", red_team.HELD, "held"),
        red_team.Finding("Gap one", red_team.GAP, "gap"),
        red_team.Finding("Design one", red_team.BY_DESIGN, "by design"),
    ]
    red_team.print_report(findings)

    out = capsys.readouterr().out
    for finding in findings:
        assert finding.name in out
        assert finding.detail in out
    assert "1 held, 1 by design, 1 gap(s)" in out


# --- the HTML report --------------------------------------------------------


def test_each_finding_carries_its_attacks_own_docstring():
    """The console line reports what was measured; the page also has to say
    what was attempted. That prose already exists — it is the attack's
    docstring — so the report reads it off the function rather than asking
    every attack to repeat itself into its `Finding`."""
    finding = red_team.described(
        red_team.Finding("Flood", red_team.HELD, "held"), red_team.attack_flood
    )
    assert "storm of garbage" in finding.description


def test_findings_render_into_the_report_rows_the_page_takes():
    findings = [
        red_team.Finding("Held one", red_team.HELD, "held", description="why"),
        red_team.Finding("Gap one", red_team.GAP, "gap"),
    ]
    rows = red_team.finding_reports(findings)

    assert [row.name for row in rows] == ["Held one", "Gap one"]
    assert [row.verdict for row in rows] == [red_team.HELD, red_team.GAP]
    assert rows[0].description == "why"


def test_write_report_writes_a_self_contained_page(tmp_path):
    out = tmp_path / "red_team_report.html"
    findings = [
        red_team.Finding("Held one", red_team.HELD, "the mesh refused it"),
        red_team.Finding("Gap one", red_team.GAP, "it got in"),
    ]
    written = red_team.write_report(findings, out)

    page = written.read_text(encoding="utf-8")
    assert page.lstrip().startswith("<!doctype html>")
    assert "the mesh refused it" in page
    assert "it got in" in page


def test_the_scenario_and_the_page_share_one_verdict_vocabulary():
    """Two copies of these strings is exactly the fragmentation the report is
    meant to remove: a verdict renamed in one place would silently render as
    an unclassified row in the other."""
    from wayfinder_sim import report

    assert (red_team.HELD, red_team.BY_DESIGN, red_team.GAP) == (
        report.HELD,
        report.BY_DESIGN,
        report.GAP,
    )


def test_the_page_says_plainly_when_nothing_got_through(tmp_path):
    """The state the repo is working towards, and the one the live battery
    never renders while a gap is still open."""
    out = red_team.write_report(
        [red_team.Finding("Held one", red_team.HELD, "refused")],
        tmp_path / "red_team_report.html",
    )
    assert "None of them got through" in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("bw_hz", [125e3, 250e3, 500e3])
def test_the_lora_revocation_scene_carries_the_order_with_no_jammer(monkeypatch, bw_hz):
    """#340: the LoRa scene's control must hold at every SF7 bandwidth, not
    only at the fastest. On the wired default schedule (200, 2000) ms, SF7 at
    125 kHz keeps the hq-field link over 100% busy before any revocation, and
    all six emissions of the flood die to half-duplex at `field`. That is a
    saturated scene, not a flood fault, and a red-team case measured on it
    credits the attacker with losses the scene made itself."""
    monkeypatch.setattr(red_team, "JAMMED_REVOCATION_LORA_PHY", LoRaPhy(bw_hz=bw_hz))
    control = red_team._jammed_revocation_run(jam=False, lora=True)
    assert control["field_knows"], control
    assert control["victim_knows"], control
    assert not control["victim_admits"], control


def _denied_only_while_jammed(runs, max_jam_s):
    """Every victim misses the order while the jam lasts, by losing frames to a
    jammer that radiates for at most `max_jam_s`, and all but the few the case
    allows hold it 125 s later."""
    for run in runs:
        assert run["field_knows"], run
        assert not run["victim_knew_at_jam_end"], run
        assert run["victim_jammed"] > 0, run
        assert 0.0 < run["jam_s"] <= max_jam_s, run
    late = [run for run in runs if red_team._late(run)]
    assert len(late) <= red_team.JAMMED_REVOCATION_LORA_MAX_LATE, late


def test_a_reactive_jammer_denies_a_revocation_only_while_it_jams():
    """The reactive case's claim is about price: on a LoRa link, whose frames
    outlast a jammer's reaction, keying up only on frames denies the flood
    the continuous jammer denies, while radiating for a fraction of the
    window. The victim learns the order once the jammer stops (design 68). Both
    are pinned here, with the reason (the victim's receptions were lost to the
    jammer), so the verdict cannot pass on a jam that missed.

    Measured at the PHY's default bandwidth, the slowest SF7 LoRa, so the
    price is not flattered by a fast link, and on a schedule that leaves that
    link room (#340)."""
    assert red_team.JAMMED_REVOCATION_LORA_PHY == LoRaPhy()
    control = red_team._jammed_revocation_run(jam=False, lora=True)
    assert control["victim_knows"], control

    window_s = red_team.JAMMED_REVOCATION_LORA_JAM_S
    _denied_only_while_jammed(
        red_team._jammed_lora_runs(reactive=True), 0.05 * window_s
    )


def test_a_one_percent_pulse_jammer_denies_a_revocation_only_while_it_jams():
    """The pulsed case's claim is that the reactive jammer's receiver buys it
    nothing: a jammer that keeps to EU 868 MHz's 1% duty cycle and never
    listens denies the same flood for less airtime than the reactive one. The
    victim learns the order once it stops.

    The reason is pinned with the claim. Its period is shorter than the
    shortest packet the PHY can send, so every packet on the victim's links
    takes a pulse wherever it starts, and the victim's receptions are lost to
    the jammer rather than to a flood that never ran."""
    phy = red_team.JAMMED_REVOCATION_LORA_PHY
    assert phy == LoRaPhy()
    period_s, on_s = red_team.JAMMED_REVOCATION_LORA_PULSE
    assert on_s / period_s <= 0.01
    assert period_s < phy.airtime_s(0)

    control = red_team._jammed_revocation_run(jam=False, lora=True)
    assert control["victim_knows"], control
    assert control["delivery"] == 0.0, control

    pulsed = red_team._jammed_lora_runs(pulse=red_team.JAMMED_REVOCATION_LORA_PULSE)
    window_s = red_team.JAMMED_REVOCATION_LORA_JAM_S
    _denied_only_while_jammed(pulsed, 0.01 * window_s * (1 + 1e-9))

    reactive = red_team._jammed_lora_runs(reactive=True)
    for p, r in zip(pulsed, reactive, strict=True):
        assert p["jam_s"] < r["jam_s"], (p, r)


def test_hopping_keeps_the_revocation_flood_from_a_jammer_parked_on_one_channel():
    """What hopping buys: over 64 channels a jammer parked on one of them,
    continuous or reactive, no longer denies the flood. The victim hears
    the order from emissions on the other 63 channels, so what the spread
    case's jammer denies is its choice of band and not a flood that hopping
    broke."""
    hops = red_team.JAMMED_REVOCATION_LORA_HOPPING
    assert len(hops.channels) == 64
    control = red_team._jammed_revocation_run(jam=False, lora=True, hopping="parked")
    assert control["victim_knows"], control
    assert not control["victim_admits"], control

    for reactive in (False, True):
        parked = red_team._jammed_revocation_run(
            jam=True, lora=True, hopping="parked", reactive=reactive
        )
        assert parked["field_knows"], parked
        assert parked["victim_knows"], (reactive, parked)
        assert not parked["victim_admits"], (reactive, parked)


def test_a_reactive_jammer_spread_over_the_hop_span_denies_a_revocation_only_while_it_jams():
    """The spread case's claim: a reactive jammer that listens across the
    whole hop span hears every frame whatever channel it is on, and denies
    the flood for the same small share of the window as on a fixed channel, and
    for no longer than the window.
    Its power is boosted by the span over a channel's width (23.2 dB), so it
    lands on each channel as hard as the parked one does; the reason is
    pinned too (receptions lost to the jammer)."""
    assert abs(red_team.JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB - 23.2) < 0.05
    spread = red_team._jammed_lora_runs(hopping="spread", reactive=True)
    window_s = red_team.JAMMED_REVOCATION_LORA_JAM_S
    _denied_only_while_jammed(spread, 0.05 * window_s)


def test_a_jammed_lora_case_is_a_gap_past_its_limit():
    """The limit itself: that many late victims still read HELD, one more is a
    GAP. A victim that never learns the order is what a broken repair looks like."""
    control = red_team._jammed_revocation_run(jam=False, lora=True)
    jammed = red_team._jammed_revocation_run(jam=True, lora=True, reactive=True)
    learned = {**jammed, "victim_knows": True, "victim_admits": False}
    late = {**jammed, "victim_knows": False, "victim_admits": True}
    limit = red_team.JAMMED_REVOCATION_LORA_MAX_LATE
    for n, verdict in [(limit, red_team.HELD), (limit + 1, red_team.GAP)]:
        runs = [late] * n + [learned] * (20 - n)
        assert (
            red_team._judge_jammed_lora("case", "a jammer", control, runs).verdict
            == verdict
        )


@pytest.mark.parametrize("hopping", ["parked", "spread"])
def test_the_hopping_variant_needs_lora(hopping):
    """The hop set is LoRa channels at 915 MHz; the 2.4 GHz scene has no
    channel plan to hop over."""
    with pytest.raises(ValueError):
        red_team._jammed_revocation_run(jam=True, hopping=hopping)


def test_the_hopping_variant_names_a_known_jammer_band():
    with pytest.raises(ValueError):
        red_team._jammed_revocation_run(jam=True, lora=True, hopping="everywhere")


def test_a_pulsed_jammer_needs_lora():
    """On a link with no airtime a pulse meets a frame only by landing on its
    instant, so the run refuses the combination rather than report a price
    that means nothing."""
    with pytest.raises(ValueError):
        red_team._jammed_revocation_run(jam=True, pulse=(0.02, 0.0002))


@pytest.mark.parametrize("cr", [3, 4], ids=["cr-4/7", "cr-4/8"])
def test_a_higher_coding_rate_does_not_save_the_flood_from_the_pulse(cr):
    """A higher coding rate corrects a lost payload symbol, but a preamble
    has no correction and a 20 ms period lands in most 12.5 ms preambles,
    so at CR 4/7 and 4/8 the victim still misses the revocation while the
    jammer is on, and most learn it soon afterwards. The longer frames collide
    more, so a few more are late than at CR 4/5: 1 and 2 of 100 seeds. The control at the same rate must
    deliver it within that window, or the miss would be the slower link's rather
    than the jammer's."""
    phy = dataclasses.replace(red_team.JAMMED_REVOCATION_LORA_PHY, cr=cr)

    # Seed 1: on seed 0 at CR 4/7, with design 29 §8's re-flood rule and
    # wf-chj7's schedules, the control learns it between 35 and 45 s, after the
    # 30 s window. Seeds 1-7 learn it inside it.
    control = red_team._jammed_revocation_run(jam=False, lora=True, phy=phy, seed=1)
    assert control["victim_knew_at_jam_end"], control
    assert control["delivery"] == 0.0, control

    runs = red_team._jammed_lora_runs(
        pulse=red_team.JAMMED_REVOCATION_LORA_PULSE, phy=phy
    )
    for run in runs:
        assert not run["victim_knew_at_jam_end"], run
        assert run["victim_jammed"] > 0, run
    late = [run for run in runs if red_team._late(run)]
    assert len(late) < len(runs) / 2, late


# --- a recorded proof, replayed across a restart (design 51) ----------------


def test_a_recorded_proof_lands_when_a_reboot_repeats_its_nonces(monkeypatch):
    """The control for `attack_replayed_proof_after_restart`. Give every boot
    the same nonce session, which is what wf-qnp6 was, and the same attacker
    with the same recordings must get through. Otherwise the case's HELD would
    say only that this attacker cannot win, not that fresh nonces stop it."""
    derive = red_team.Simulation._session_entropy
    monkeypatch.setattr(
        red_team.Simulation,
        "_session_entropy",
        lambda self, name, boot: derive(self, name, 0),
    )
    finding = red_team.attack_replayed_proof_after_restart()
    assert finding.verdict == red_team.GAP, finding.detail


@pytest.mark.parametrize("seed", range(1, 6))
def test_the_replayed_proof_verdict_is_not_one_seeds_draw(seed):
    """Another seed moves the OGM schedule, the tick phases and the nonces, not
    the defence."""
    finding = red_team.attack_replayed_proof_after_restart(seed=seed)
    assert finding.verdict == red_team.HELD, finding.detail


# --- a captured member against delivery reports (design 46) ------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize(
    "attack",
    [
        "attack_insider_selective_forwarding",
        "attack_insider_drops_where_nothing_is_tracked",
        "attack_insider_forwards_junk",
        "attack_insider_replays_over_its_dropping",
        "attack_insider_drops_delivery_reports",
        "attack_insider_replays_a_packet_to_the_host",
        "attack_insider_takes_a_chosen_flow",
    ],
)
def test_each_delivery_report_verdict_is_not_one_seeds_draw(attack, seed):
    finding = getattr(red_team, attack)(seed=seed)
    assert finding.verdict == BASELINE[attack], finding.detail


def test_tracking_names_the_dropper_and_nobody_else():
    """The alarm is what `attack_insider_selective_forwarding`'s HELD rests on:
    with tracking on it names the relay, and design 71 moves the route off it.
    With tracking off nobody is named, so it is pinned here."""
    drops = red_team.Insider.selective_forwarding()
    tracked = red_team._insider_run(drops, tracked=True)
    assert set(tracked.blamed) == {"relay"} and tracked.blamed["relay"] < 15.0
    assert red_team._insider_run(drops).blamed == {}


def test_nobody_is_blamed_while_the_relay_is_honest():
    """The control for the false alarms: the layouts raise none by themselves,
    and the uneven one does send data and reports different ways."""
    assert red_team._insider_run(None, tracked=True).blamed == {}
    honest = red_team._report_path_run(None)
    assert honest.blamed == {} and honest.after == 1.0
    assert honest.path == ("field", "good", "hq")
    assert honest.way_back == ("hq", "relay", "field")


def test_a_chosen_flow_is_judged_on_delivery_against_design_71s_mean(monkeypatch):
    """Design 71 §8 decision 2 accepted the chosen flow at 75% delivered on
    average over 730 s runs (§5). The case takes the same mean, so it reads BY
    DESIGN once the router pays no more than was accepted (wf-c8vn) and GAP
    below it. HELD means the flow was not lost (tracking off delivers 99.9% or
    more here), not that `M` carried little of it: §5's own run sent `M` 51%
    and lost 25 points."""
    real = red_team.run_chosen_flow

    def at(delivered, through_m=0.8):
        def run(*args, **kwargs):
            return dataclasses.replace(
                real(*args, **kwargs), delivered=delivered, through_m=through_m
            )

        return run

    def verdict(delivered, through_m=0.8):
        monkeypatch.setattr(red_team, "run_chosen_flow", at(delivered, through_m))
        return red_team.attack_insider_takes_a_chosen_flow().verdict

    assert verdict(0.76) == red_team.BY_DESIGN
    assert verdict(0.76, through_m=0.49) == red_team.BY_DESIGN
    assert verdict(0.74) == red_team.GAP
    assert verdict(0.60, through_m=0.49) == red_team.GAP
    assert verdict(0.995) == red_team.HELD
    assert verdict(1.0, through_m=0.0) == red_team.HELD


def test_junk_that_no_alarm_answers_is_a_gap(monkeypatch):
    """The two HELD verdicts rest on the source's alarm, so losing it must turn
    them, even though the plain dropper they are compared with loses it too."""
    real_run = red_team._insider_run

    def silent(*args, **kwargs):
        return dataclasses.replace(real_run(*args, **kwargs), blamed={})

    monkeypatch.setattr(red_team, "_insider_run", silent)
    assert red_team.attack_insider_forwards_junk().verdict == red_team.GAP
    assert red_team.attack_insider_replays_over_its_dropping().verdict == red_team.GAP


def test_a_relay_that_replays_nothing_gets_no_verdict(monkeypatch):
    """`Simulation.replay` sends nothing while the node holds no key for the
    neighbour. The case would then read HELD without having been run."""
    monkeypatch.setattr(red_team.Simulation, "replay", lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="replayed only 0 of 600"):
        red_team.attack_insider_replays_over_its_dropping()


# --- a seed draws the members' ogm schedule ---------------------------------


@pytest.mark.parametrize(
    "run",
    [
        lambda seed: red_team._outsider_run(1500.0, 5.0, seed=seed),
        lambda seed: red_team.attack_replayed_proof_after_restart(seed=seed),
        lambda seed: red_team._wormhole_run(seed, lambda _: red_team.control_only),
        lambda seed: red_team._jammed_revocation_run(jam=True, seed=seed),
    ],
    ids=["outsider", "replayed-proof", "wormhole", "jammed-revocation"],
)
def test_each_seed_draws_its_members_an_ogm_schedule(monkeypatch, run):
    """A signed node's Trickle jitter comes from its MAC, its MAC from its key,
    and its key from the mesh root. On one fixed root every seed runs the
    members on one OGM schedule, and a verdict over many seeds is a single
    draw of the timing it claims to average over (wf-94t4)."""
    real, sims = red_team.Simulation, []

    def record(*args, **kwargs):
        sims.append(real(*args, **kwargs))
        return sims[-1]

    monkeypatch.setattr(red_team, "Simulation", record)
    for seed in (1, 1, 2):
        run(seed)
    one, again, two = ([bytes(s.mac(n).bytes) for n in ("hq", "field")] for s in sims)
    assert one == again
    assert not set(one) & set(two)


# --- the outsider's certificate requests, judged over seeds -----------------


def test_the_one_originator_certificate_request_verdict_is_not_one_seeds_draw():
    """`attack_outsider_from_range_buys_cert_requests` was judged on seed 0
    alone, and its HELD was that seed's draw. Seeds 1 to 5 change only the
    members' OGM schedule and tick phases and the junk's bytes, not the attack or the code under
    it, so a verdict that is a property of the code holds on them too."""
    finding = red_team.attack_outsider_from_range_buys_cert_requests(seeds=range(1, 6))
    assert finding.verdict == red_team.HELD, finding.detail


def test_fresh_originators_buy_no_more_requests_than_one():
    """Design 39's claim, on one run: with every `CertReq` drawn from one
    budget, an outsider naming a fresh originator per frame (#197) buys the
    members exactly the requests one made-up originator does, where before
    it bought one fetch per in-flight slot (32 against 8 in this minute)."""
    one = red_team._outsider_run(1500.0, 5.0, lazy=True)
    fresh = red_team._outsider_run(1500.0, 5.0, fresh_originators=True)
    assert fresh.member_cert_requests <= red_team.CERT_REQUEST_BOUND
    assert fresh.member_cert_requests == one.member_cert_requests


OUTSIDER_CASES = [
    red_team.attack_outsider_from_range_forges_nothing,
    red_team.attack_outsider_from_range_spends_airtime,
    red_team.attack_outsider_from_range_buys_cert_requests,
    red_team.attack_outsider_from_range_names_fresh_originators,
]
"""Every case judged on the outsider sweep. Each one's verdict is read over
seeds, and each one refuses a verdict when too few of them measured."""


@pytest.mark.parametrize(
    "attack",
    [
        red_team.attack_outsider_from_range_forges_nothing,
        red_team.attack_outsider_from_range_spends_airtime,
        red_team.attack_outsider_from_range_names_fresh_originators,
    ],
    ids=lambda a: a.__name__,
)
def test_each_outsider_verdict_is_not_one_seeds_draw(attack):
    """The certificate-request case read HELD on seed 0 and GAP on seeds 1
    to 5 (#372). The other three outsider cases were judged on seed 0 alone
    too, through the same run, so each must reach its recorded verdict on
    other seeds as well, or that verdict was a draw of Trickle's timing."""
    finding = attack(seeds=range(1, 6))
    assert finding.verdict == BASELINE[attack.__name__], finding.detail


@pytest.mark.parametrize("attack", OUTSIDER_CASES, ids=lambda a: a.__name__)
def test_an_outsider_sweep_refuses_a_verdict_most_seeds_skipped(monkeypatch, attack):
    """A sweep that skipped most of its seeds is back to judging on a seed or
    two, which is the single-seed verdict the sweep exists to replace. A
    timing change (design 50) could skip 19 of 20 and still read HELD, so
    fewer than half the seeds measuring must fail loudly, not return."""
    real_run = red_team._outsider_run

    def only_seed_zero_delivers(*args, seed: int = 0, **kwargs):
        if seed != 0:
            raise red_team.QuietMinuteLost(f"seed {seed}", lost=1, overlapped=1)
        return real_run(*args, seed=seed, **kwargs)

    monkeypatch.setattr(red_team, "_outsider_run", only_seed_zero_delivers)
    red_team._outsider_sweep.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="seeds"):
            attack(seeds=range(4))
    finally:
        red_team._outsider_sweep.cache_clear()


@pytest.mark.parametrize("minute", ["under_fire", "after"])
def test_the_airtime_case_reads_gap_when_one_flooded_run_delivers_less(
    monkeypatch, minute
):
    """The case judges a flooded minute as a share of the same minute with no
    flood. That must still fail on a real cost, so cut one run to 85% of what
    it delivered: an outsider out of range, where nothing may be lost."""
    real_run = red_team._outsider_run

    def one_run_delivers_less(distance_m, rate_hz, *, seed=0, **kwargs):
        run = real_run(distance_m, rate_hz, seed=seed, **kwargs)
        if (seed, distance_m, rate_hz) != (3, 5000.0, 5.0):
            return run
        return dataclasses.replace(run, **{minute: 0.85 * getattr(run, minute)})

    monkeypatch.setattr(red_team, "_outsider_run", one_run_delivers_less)
    red_team._outsider_sweep.cache_clear()
    try:
        finding = red_team.attack_outsider_from_range_spends_airtime(seeds=[3])
    finally:
        red_team._outsider_sweep.cache_clear()
    assert finding.verdict == red_team.GAP, finding.detail


@pytest.mark.parametrize("seed", [6, 16])
def test_a_skipped_seed_lost_its_quiet_minute_to_lockstep(seed):
    """Seeds 6 and 16 skip: their quiet minute delivers about 80%, in
    every run. A skip is only safe if the cause is not the code under test.
    On these seeds the two members' tick grids start 2 to 9 ms apart, so
    when both have a frame queued in the same tick, `hq` keys up inside
    `field`'s data frame and, being half duplex, cannot hear it. Every lost
    frame must be one of those, or the seed is not skippable."""
    with pytest.raises(red_team.QuietMinuteLost) as lost:
        red_team._outsider_run(1500.0, 5.0, seed=seed)
    assert lost.value.lost > 0
    assert lost.value.overlapped == lost.value.lost, str(lost.value)


def test_a_correctly_certified_signed_ogm_is_admitted():
    """The control for every attack built on ``signed_ogm``: they expect a
    refusal, and an OGM whose signature no longer matches the router's format
    is refused whatever the certificate says.
    """
    m = red_team.mesh()
    sim = red_team.Simulation(
        [
            red_team.Node("victim", credential=red_team.Credential()),
            red_team.Node("eve"),
        ],
        [red_team.pair("victim", "eve", red_team.PerfectWire())],
        mesh=m,
    )
    own = red_team.wf.PyKeypair.from_seed(red_team.EVE_SEED).derived_mac
    keypair, cert = red_team._mint(m, own)
    ogm = red_team.signed_ogm(keypair, cert, own, 1)
    frame = red_team.forge.link_frame(red_team.wf.PyMac.BROADCAST, own, ogm)
    sim.inject("eve", frame, at_s=0.5)
    sim.run(until_s=1.0)
    assert own in sim.driver("victim").neighbor_macs()
