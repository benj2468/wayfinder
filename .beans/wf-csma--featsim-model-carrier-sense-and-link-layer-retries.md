---
# wf-csma
title: 'feat(sim): model carrier sense and link-layer retries in the shared medium'
status: completed
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T17:30:00Z
---

`Medium` is pure ALOHA: nobody listens before talking and a lost unicast is never resent. That is right for the LoRa drivers and wrong for Wi-Fi and ESP-NOW, which are the radios a robot would carry.

**Why now.** Real programs run over the sim (wf-l1ve), and they talk in both directions at once. I ran a ROS 2 talker and listener for 9 s on `live_mesh.py`'s 6 Mb/s radio at a 0.2 ms transmit delay, 8 times: 2 runs heard nothing, and a quarter to a half of each side's receptions were lost to collisions and half-duplex. At 5 ms all 6 runs heard messages; with no `Medium`, both runs lost nothing after discovery. The scene uses a 5 ms transmit delay as a stand-in, which caps a radio at roughly 400 frames/s, too few for video.

**What a design should answer.** Where the radio parameters come from (slot, backoff window, retry limit, which frames are acknowledged) for one named Wi-Fi mode and for ESP-NOW; hidden nodes, which carrier sense does not fix; what the router sees of a retried frame. Design 50 §9 set 802.15.4's CSMA-CA aside because no scenario named that radio; this is a different radio with a scenario. `Medium` is ported to the browser sandbox (design 42 §5), so a change is a change to both.

**Design:** `docs/design/implemented/56-sim-listen-before-talk.md`, accepted by Ben on 2026-12-22.

## Summary of Changes

`Medium(csma=WIFI_6M)` or `ESP_NOW` makes a simulated segment's radios listen first, back off, and resend a unicast frame until it is acknowledged. A sandbox scenario file asks for the same with `radio.csma`. Off by default in both. Collision rates match Bianchi's model of 802.11, and six scenes run through both engines and must land in the same bands. `live_mesh.py` uses it instead of a 5 ms transmit delay.
