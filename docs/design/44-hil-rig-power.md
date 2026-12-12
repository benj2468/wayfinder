# Design: keeping the HIL rig's Pi out of undervoltage

**Status:** proposed. Amends design 43 §4.2 (power) and §7 (observability) after
the rack's first evening powered up; nothing here is built yet.

Design 43 §4.2 predicted that "an undersized Pi supply shows up as undervoltage
resets mid-run, which the rig-health step would report as a flaky rig." The
first evening with the rack assembled showed the warning before any test ran.
This doc records what was seen, separates the candidate causes, orders the
checks that tell them apart, and picks a fix for each outcome, so the next
session at the bench is a checklist rather than an investigation.

## 1. What was observed

On `golda` (Raspberry Pi 3, NixOS, mainline kernel), with the rack as it stood
on 2026-12-09:

- The kernel's `rpi_volt` hwmon logged `Undervoltage detected!` repeatedly:
  four times in the first ~150 s of one boot (34 s, 66 s, 72 s, 143 s), and
  again at 06:31 and 06:32 UTC in another boot, minutes after boot finished.
  Each cleared within 2–4 s (`Voltage normalised`).
- The rig was idle: no test, no substitution, no flashing. The load was boot
  plus `tailscaled`, the GitHub runner registering, and `dnsmasq`.
- The reboots that evening were the operator's, not brown-outs. No crash has
  been attributed to the undervoltage yet. The warning is the early signal,
  not yet the failure.

What was drawing from the Pi's USB at the time:

| port | device | notes |
|---|---|---|
| internal `1-1.1` | SMSC LAN9514 Ethernet | on the board; unavoidable |
| `1-1.4` | Realtek RTL8156 2.5 GbE adapter (`dut0`) | **directly on the Pi's own port**, not on the hub |
| `1-1.2` | the external 7-port hub (two chained RTS5411s, `1-1.2` and `1-1.2.4`) | supply arrangement unconfirmed: see §2 |
| behind the hub | nRF52840 dongle, ESP32, ESP32-S3 | the ESP32s powered but not enumerated (charge-only cables) |

The Pi 3 has one micro-USB input feeding the SoC and every USB port, with a
shared limit on the ports (design 43 §4.2: about 1.2 A). The undervoltage flag
trips when that input sags below about 4.63 V, so anything that draws through
the Pi, plus the resistance of the supply cable, eats into one margin.

### 1.1 Measured the next morning (2026-12-10)

Two things changed before these boots, together: the Pi moved from its own
external supply to the rack's supply, and the two ESP32 boards were unplugged.

- **The hub reports itself self-powered.** Both RTS5411s give
  `bmAttributes = 0xe0` (bit 6 set) and `bMaxPower = 0 mA`. That narrows cause
  (1) without clearing it (§3 step 1).
- **The RTL8156 adapter declares 200 mA** (`bMaxPower`) and draws it from the
  Pi's own port `1-1.4`.
- **Its bring-up dips the rail.** The journal holds seven boots with the
  adapter attached. Four of them logged an undervoltage event during start-up,
  and in each of those four it lands within a second of the kernel binding
  `dut0`. The other three logged none at bring-up. The five most recent boots:

  | boot | `dut0` bound | first undervoltage | later events |
  |---|---|---|---|
  | evening, −4 | 38.56 s | 38.99 s | 17 more through 152 s |
  | evening, −3 | 33.63 s | 34.21 s | 5 more through 401 s |
  | evening, −2 | 28.11 s | 29.05 s | none |
  | morning, −1 | 27.98 s | none | one at 716 s: the operator's power cut |
  | morning, 0 | 39.02 s | 39.97 s | none |

- **The repeated events are gone** on the rack supply with the ESP32s out: zero
  in 677 s on one boot, and only the bring-up dip on the next. Which of the two
  changes cured them is not yet separable. Re-attaching the ESP32s (on
  data-carrying cables, now on order) with the rack supply unchanged is the test.

So cause (2) is confirmed as a transient at bring-up. Moving the adapter
behind the hub (§4.1) removed it: on hub `1-1.2` port 1, `dut0` bound at 204 s
with no undervoltage event that boot. The repeated events point at
cause (1) or (3) and wait on the ESP32 re-test.

## 2. Candidate causes

These are not exclusive; more than one may contribute.

1. **The hub is drawing from the Pi.** Either its own supply isn't connected,
   or it is a hub that powers its downstream ports from upstream VBUS even
   when its own supply is present. Then the dongle and both ESP32 dev boards
   load the Pi's input. Two ESP32 boards idling in their bootloader, plus a
   dongle, are a plausible few hundred milliamps.
2. **The RTL8156 adapter on the Pi's own port.** A 2.5 GbE adapter is among
   the heavier USB loads on the rack, and it is the one device deliberately
   *not* behind the powered hub.
3. **The Pi's supply or its cable.** A micro-USB supply that is not a true
   5.1 V / 2.5 A, or a thin or long cable, sags under load spikes even when the
   average draw is modest. This is the most common cause of the warning on a
   Pi 3 in general.
4. **Back-feed** (the opposite direction). A hub whose supply pushes 5 V up its
   upstream port fights the Pi's own supply. That is worse for the hardware
   than undervoltage, but it would not by itself show up as undervoltage. It is
   listed because the fix for (1) must not create it.

## 3. Telling them apart

Cheapest first. Each step either names the cause or removes one.

1. **Read what the hub says about itself** (no hardware change). On the Pi:
   `lsusb -v -s <bus>:<dev>` for both `0bda:5411` entries, and
   `cat /sys/bus/usb/devices/1-1.2/bmAttributes`. Bit 6 (`0x40`) set means the
   hub reports itself self-powered. A hub reporting bus-powered is cause (1)
   outright. A self-powered report does not clear it, since cheap hubs report
   self-powered and still draw from upstream, but it narrows things.
2. **Check the hub's supply is physically in.** The usual cause of (1) is a
   barrel jack that was never plugged in or a PSU switched off at the strip.
3. **Bisect by unplugging**, counting `Undervoltage detected` in
   `journalctl -k -b` over the same 10 minutes after each boot:
   - baseline, as racked;
   - hub upstream cable out;
   - RTL8156 out as well.

   Where the count drops to zero names the load.
4. **Measure, if bisection is ambiguous.** A USB inline power meter between the
   Pi and the hub's upstream port shows directly what the hub draws from the
   Pi. With its own supply connected, a well-behaved self-powered hub should
   draw only a few milliamps from upstream.

## 4. Fixes, by outcome

### 4.1 Always, whatever §3 finds

- **The Pi gets a known-good supply**: the official Raspberry Pi 5.1 V / 2.5 A
  micro-USB supply (the cable is captive, which removes the cable variable), on
  the rack's PDU. Design 43 §4.2 already specifies 5.1 V / 2.5 A; this makes it
  a specific part rather than a rating.
- **Move the RTL8156 to the powered hub**, on a port reserved for it: inventory
  role `dut-net`, never power-switched by the harness. This costs no bandwidth,
  because every USB device on a Pi 3 already shares the one USB 2.0 link to the
  SoC. Losing that port's power drops the whole DUT segment, so the harness must
  never be pointed at it. The way to enforce that is to leave the port out of
  `hil.toml`'s `power` tables entirely (design 43 §4.5), not to rely on a
  convention.

### 4.2 If the hub draws from the Pi (cause 1)

In order of preference:

1. **Connect or replace the hub's supply** so it is genuinely self-powered. If
   the hub draws significantly from upstream *with* its supply connected (§3
   step 4), it is the wrong hub. Design 43 already requires `ppps`; add "draws
   under ~10 mA from upstream with its own supply" to the acceptance check on
   arrival.
2. **One 5 V rail for both the Pi and the hub.** A single regulated 5 V supply
   sized for the whole rack (e.g. a DIN-rail or enclosed 5 V / 6–10 A unit on
   the PDU) feeds the hub's input and the Pi's. With both on the same rail,
   back-feed (cause 4) stops mattering: there is no second supply to fight.
   This is the tidiest rack outcome, but it means wiring a barrel or terminal
   lead to the hub and a micro-USB lead to the Pi. Feeding the Pi through its
   GPIO 5 V pins bypasses its input polyfuse, so a fused rail is required
   rather than optional.
3. **A VBUS-blocking adapter** between the Pi and the hub's upstream port: data
   lines through, 5 V cut. This is the suggestion that started this doc, and it
   does stop the Pi powering the hub in both directions. It is last rather
   than first for one reason that must be checked before relying on it: **a
   USB 2.0 self-powered hub is required not to connect to the host while it
   sees no VBUS on its upstream port**, and spec-compliant hub controllers sense
   upstream VBUS to decide when to attach. With VBUS cut, the hub may never
   enumerate at all. If a blocker is tried, the acceptance test is simply that
   `lsusb` still lists both `0bda:5411` hubs after a cold boot *and* after the
   hub's own supply is cycled. Option 1 or 2 avoids the question entirely.

### 4.3 If only the supply or cable is at fault (cause 3)

§4.1's official supply is the fix. Nothing else changes.

### 4.4 What is not on the table

- **Switching the Pi's own ports off** (`uhubctl` on `0424:9514`). Design 43
  §4.1 already rules this out: on a Pi 3 the ports are ganged with the onboard
  Ethernet, so cutting them takes the rig off the network. The udev rule in
  `nix/machines/hil-rig/common.nix` already keeps the `hil` group away from
  that hub.
- **`max_usb_current` or similar firmware settings.** They raise or lower the
  Pi's port current limit. They do nothing for a supply that sags, and raising
  the limit makes a marginal supply worse.

## 5. Make undervoltage a rig-health result, not a flake

Independent of the hardware fix, and the part that is software: design 43 §7
says "the rig is down" and "the code is broken" must never share a red X. An
undervoltage event during a job is exactly the case that would otherwise
masquerade as a flaky test, such as a board vanishing mid-flash or a probe
timing out.

- **The rig-health step (design 43 §4.7 step 1) reads the boot's undervoltage
  history.** It counts `Undervoltage detected` in `journalctl -k -b` (or
  equivalently the `rpi_volt` hwmon's `in0_lcrit_alarm`) at the start and end of
  the job. Any event **during** the job marks the run's rig-health result failed
  with the count and timestamps, whatever the tests reported. Events before the
  job started are reported but do not fail it: a boot-time dip is information,
  not a verdict on this run.
- **The rig exports it.** A tiny `hil-power` systemd service on the rig logs a
  structured line per event, so an operator sees power trouble the same way
  they would see it from any other host, without reading kernel logs.

This is gatable without the hardware fix and keeps paying after it: a supply
that ages into sagging shows up as a rig-health result, not as a month of
mysterious flakes.

## 6. Plan

1. **At the bench** (operator, ~15 minutes): §3 steps 1–3, then §4.1. Record
   the hub's `bmAttributes` and the bisection counts in this doc's §1, so the
   decision in step 2 rests on numbers.
2. **Hardware decision** from what §3 showed: §4.2 option 1, 2 or 3, or
   nothing beyond §4.1.
3. **Software** (one MR on top of the `hil-rig` configuration): the §5
   rig-health check and the `dut-net` role/port reservation. Test-first where
   it is testable off-rig: the undervoltage counter parses a captured
   `journalctl -k` fixture, the same way `hil-discover`'s drafts are specified
   against a fixture sysfs tree.
4. **Update design 43 §4.2** with the supply part number, the hub acceptance
   check and the `dut-net` port, then retire this doc to `implemented/`.
