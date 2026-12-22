---
# wf-tru5
title: 'feat(sim): check the radio model against recorded links'
status: draft
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T04:15:00Z
---

The path loss, fading and delivery curves are tuned to be plausible, not fitted to a radio (`FreeSpacePathLoss`'s docstring says so), so the sim supports comparisons between settings but no claim about a real range or delivery ratio. The roadmap already names "validating the channel and terrain models against real-radio numbers".

Record frames sent, frames heard and RSSI against position for one real radio over a walk or a drive, publish the log, and report how far the model is from it. Then let a `Channel` replay such a log directly. The recording needs boards, so it waits for the hardware freeze to end; the log format, the replay channel and the comparison do not, and a public trace can stand in.
