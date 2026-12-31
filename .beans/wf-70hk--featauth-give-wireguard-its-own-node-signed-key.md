---
# wf-70hk
title: 'feat(auth): give wireguard its own node-signed key'
status: todo
type: feature
priority: high
tags:
    - effort::M
    - type::security
    - agent::security
created_at: 2026-12-30T14:33:34Z
updated_at: 2026-12-31T13:53:56Z
parent: wf-w1rg
blocking:
    - wf-t4nl
blocked_by:
    - wf-k9rv
---

🤖 Design 70 §6. WireGuard gets its own X25519 key instead of reusing the certificate's, so no key is shared between WireGuard and design 27.

The private key is derived from the identity seed with its own label, so nothing new is stored. The node signs `SIG_DOMAIN_WG ‖ mesh_id ‖ mac ‖ ed_pubkey ‖ wg_pubkey` with its Ed25519 identity, under a domain prefix no other signed message can start with. Two `wayfinder-tap` nodes swap signed keys end to end with `KeyReq`/`KeyAns` (design 70 §6), once per pair before the first handshake; relays forward them unread. The certificate does not change, and boards are not touched.

Done when:

- a signed key verifies only against the certificate of the node that signed it, and a key signed for another MAC, mesh or identity is refused
- a node fetches a peer's key before the first handshake, once, and a handshake with a key that does not verify never starts
- a `KeyReq` that does not verify against its `src`'s certificate gets no answer, and a flood of replayed ones stays within the answer budget (one per tracked member, refilling one a minute; one per member per 10 s)
- a request that gets no answer is resent after 1 s, 2 s and 4 s and then given up, and the frames waiting on it are dropped under `strict`
- revoking a member drops its signed key with its session
- the signed key's parser has a fuzz target
- a test shows the new domain prefix cannot be the start of any other message the identity key signs
