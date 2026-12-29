---
# wf-cnt2
title: 'docs(design): keep per-flow delivery counts an operator can read at both ends'
status: draft
type: feature
priority: normal
tags:
    - area::routing
    - area::ml
created_at: 2026-12-22T19:10:00Z
updated_at: 2026-12-22T19:10:00Z
---

`wayfinder_ml.insider_locate` finds a relay that withholds data by pooling, over the whole mesh, how much of each flow arrived. It runs on the simulator only, because the router keeps no such count: the ledgers of design 46 are proposed and not built.

It works better when both ends of a flow are asked what they sent and received than when only the source is asked for what design 46's reports told it, because a lost report reads as lost data. The numbers are in `ml/README.md`.

Design 46 keeps a receiver ledger but exposes only its occupancy (§5). Decide, with that doc's §9:

- whether the receiver's per-source count joins the management read;
- whether a first version could ship the tagged data frame and both counts without the report frames, for a mesh whose operator can reach its nodes. What that gives up is a source that knows on its own, with no operator.

The end-to-end tag of design 46 §3.1 is needed either way: without it an insider can forward junk in place of the data and keep the receiver's count up.
