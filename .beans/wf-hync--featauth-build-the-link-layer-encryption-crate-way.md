---
# wf-hync
title: 'feat(auth): build the link-layer encryption crate, wayfinder-linksec (design 27)'
status: scrapped
type: feature
priority: normal
tags:
    - agent::security
created_at: 2026-12-28T03:35:56Z
updated_at: 2027-01-01T19:06:07Z
---

SecTAG, AEAD, replay window, the exchange messages and their state machine, with design 27 §11's tests and fuzz targets. The AEAD itself already exists as `wayfinder_auth::aead` (#221), and nothing calls it.

**Draft until Ben decides two things:**

- [ ] Whether design 27's §10 gate passes. Both halves of the spike are done (#221, #234) and §10.2 records the result. The cycle count on a Cortex-M4 is wf-220 and does not block it.
- [ ] Whether to build this or the design in #601, which files its own bean for the crate (wf-l5cy). If #601 is accepted, scrap this one.

Was S.3 of the agent roadmap.

## Reasons for Scrapping

🤖 Design 70 (#601) was accepted, and wf-l5cy builds this crate (#737).
