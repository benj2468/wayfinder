---
# wf-q8hw
title: 'feat(firmware): relay encrypted broadcasts on the boards'
status: in-progress
type: feature
priority: high
tags:
    - effort::M
    - agent::firmware
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T16:04:11Z
parent: wf-w1rg
blocked_by:
    - wf-b7rd
---

🤖 Design 70 §4. Boards relay broadcasts, so they must open and seal them. Give the router each board's random source, store the setting, and stay inside the flash and stack budgets. The WL55 is the tight one: 64 KB of RAM, and its flash budget is 227 KB of 252.

The STM32F411 has no random source and no certificate, so it stays out of authenticated meshes, as today.

Done when a real nRF52840 and a WL55 each relay an ARP between two encrypted nodes. wf-220 measures the cipher's speed.
