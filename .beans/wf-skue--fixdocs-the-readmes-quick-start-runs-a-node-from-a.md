---
# wf-skue
title: 'fix(docs): the readme''s quick start runs a node from a node.yaml that does not exist'
status: todo
type: bug
priority: low
tags:
    - area::docs
created_at: 2026-12-20T01:06:28Z
updated_at: 2026-12-20T01:06:28Z
---

README.md's Quick Start says `cargo run -p wayfinder-tap -- --config node.yaml`, but no node.yaml exists in the repo, so the command fails on a clean checkout. The landing page's Start section (PR for roadmap M.3) gives a verified two-node localhost recipe instead: two UDP-linked nodes with a Tls server and identity_seed_path under /tmp, queried with `wayfinder-ctl --connect 127.0.0.1:7700 --identity /tmp/wf-a.seed routes`. The README could reuse it, or ship an example config.
