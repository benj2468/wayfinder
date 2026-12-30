---
# wf-70hk
title: 'feat(auth): give wireguard its own node-signed key'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - effort::M
    - type::security
created_at: 2026-12-30T14:33:34Z
updated_at: 2026-12-30T14:33:34Z
parent: wf-w1rg
blocking:
    - wf-t4nl
blocked_by:
    - wf-k9rv
---

🤖 Design 70 §6. WireGuard gets its own X25519 key instead of reusing the certificate's, so no key is shared between WireGuard and design 27.

The private key is derived from the identity seed with its own label, so nothing new is stored. The node signs `SIG_DOMAIN_WG ‖ mesh_id ‖ mac ‖ ed_pubkey ‖ wg_pubkey` with its Ed25519 identity, under a domain prefix no other signed message can start with. Any node that holds a peer's signed key may hand it out, since it is public and verifies against the peer's certificate. A `wayfinder-tap` fetches it once per peer before the first handshake. The certificate does not change, and boards are not touched.

Done when:

- a signed key verifies only against the certificate of the node that signed it, and a key signed for another MAC, mesh or identity is refused
- a node fetches a peer's key before the first handshake, once, and a handshake with a key that does not verify never starts
- revoking a member drops its signed key with its session
- the signed key's parser has a fuzz target
- a test shows the new domain prefix cannot be the start of any other message the identity key signs
