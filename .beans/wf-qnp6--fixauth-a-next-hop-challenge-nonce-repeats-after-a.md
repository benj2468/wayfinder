---
# wf-qnp6
title: 'fix(auth): a next-hop challenge nonce repeats after a restart or a SetAuth, so a recorded response proves the neighbour again'
status: in-progress
type: bug
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-20T23:26:59Z
updated_at: 2026-12-24T16:03:45Z
---

The challenge nonce is frame_tag(X25519(own, own), challenge_counter, ...). The key is a function of the persisted identity seed, and challenge_counter starts at 0 whenever an OgmAuth is built (auth/mod.rs:1058): at every boot and at every SetAuth (wayfinder-server adapter.rs:1584). So a node's k-th challenge to a neighbour carries the same nonce in every session.

Checked on main (ec0a2e0) with a unit test on the auth fixtures: b challenges a, records a's answer, is rebuilt from the same seed, challenges a again. The nonce is equal and verify_challenge_response accepts the recorded answer.

An outsider who records a neighbour's proof responses (keyed by the clear nonce) can replay them after the challenger restarts. The directed trailer does not stop it (same pairwise key, no high-water after a restart, and a stale counter with a challenge outstanding is held as a restart candidate, then rewinds the replay guard). With an OGM repeated near the challenger, the route moves to the attacker without a live tunnel. It also defeats design 36's delivery check, since old responses carry old honest counts.

Design 51 (docs/design/51-challenge-nonce-session.md) proposes the fix: a per-boot SessionEntropy from the OS or board TRNG, held by the router, keying the nonce PRF; fail closed when unseeded. Its fix touches every shell, so it goes through that design.
