---
# wf-a4z6
title: 'fix(routing): a link that accepts no data still advertises routes on it'
status: todo
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-28T03:54:35Z
updated_at: 2026-12-28T03:54:35Z
---

🤖 **routing-engineer**: found while fixing wf-3fh2. From reading the code, not reproduced.

With `rx_data` off and `tx_ogm` on, a node re-floods OGMs onto a link and drops the data that comes back on it (`handle_batman_frame` in `libs/wayfinder/src/lib.rs`). A neighbour there may route through this node although another way works. It is the mirror of wf-3fh2, on the receiving side.

Turning `tx_ogm` off on the same link avoids it today. A fix has to choose what such a link still announces: this node's own OGM says that it exists, but also attracts data for it.
