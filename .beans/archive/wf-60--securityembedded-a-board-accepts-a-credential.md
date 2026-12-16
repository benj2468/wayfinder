---
# wf-60
title: 'security(embedded): a board accepts a credential naming a MAC it does not route under'
status: completed
type: bug
created_at: 2026-09-28T04:43:53Z
updated_at: 2026-09-28T04:43:58Z
---

> Imported from GitLab wf-58, opened 2026-09-09, closed 2026-09-10.

Found on a real nRF52840 DK by the new HIL rig (`libs/wayfinder-hil`), on branch `bjc/hil-test-tier`. Not reachable from the host suite.

## What happens

`SetAuth` with a non-empty seed installs a credential, and the node accepts it without complaint — but keeps routing under its previous address:

```
node info: node_id=da182c334bc4  ...  clock_posture=AtLeast
security:  auth_enabled=true mesh_id=0x48494c00 node_mac=663d1a49a076 ...
```

`node_id` is `GetNodeInfo`'s, i.e. `RouterView::node_id` → `router.self_ident()` (`libs/wayfinder-server/src/adapter.rs:753`). `node_mac` is the installed certificate's. Nothing on the `SetAuth` path updates the router's own identifier, so after the install the node **routes as one MAC and is certified as another**.

## Why it matters

A `MembershipCert` binds a key to a MAC, and `verify_cert` checks that binding. This node's OGMs carry an originator (`da18…`) that its credential does not name (`663d…`), so a clocked peer performing the binding check should refuse them.

That consequence is **reasoned, not observed** — confirming it needs a second board, which the bench does not have yet (design 21 §5's test 4). Filing on the divergence, which is directly observed.

## Why it has not bitten before

No board wired `set_auth`/`OgmAuth`, so this path had never run on hardware. Design 20 is what made `SetAuth` over a board's management port functional — it previously rejected every certificate as not-yet-valid — so this is the next wall behind that one, not a regression from it.

## The awkward part

On an nRF board the mesh MAC is **FICR-derived** (`libs/wayfinder-nrf/src/identity.rs:23`), while a certificate's MAC must be the address its *key* derives (`Keypair::derived_mac`, a hash of the public key). Those two cannot be made to agree by choosing a better seed: matching a specific ~46-bit address would mean grinding keypairs. So this is not a caller mistake the rig can avoid, and `wayfinderctl enroll`'s existing `--mac` cross-check (`bins/wayfinder-ctl/src/auth.rs:229`) only catches the operator-facing half of it.

## Options

1. **The node refuses it.** `SetAuth` rejects a credential whose MAC is not the node's own — cheapest, and turns a silent incoherent state into a stated one. It does not by itself let a board hold a credential.
2. **The node adopts the installed identity, MAC included**, and persists it. The adapter already persists the installed identity (`set_auth_persists_the_installed_identity`, `adapter.rs:2913`) and `identity.rs` already persists a MAC, so the pieces exist; making the *running* router follow is the gap. Interacts directly with wf-54.
3. **The board's identity comes from a keypair rather than FICR**, with FICR seeding only the initial key. Largest change, and the only one under which a board's address and its credential are the same fact by construction.

Option 1 is worth doing regardless of which of 2/3 is chosen, since accepting a credential that cannot be used is a bad state to be silent about.

## Reproduction

Requires a DK. On `bjc/hil-test-tier`, with `hil.toml` naming it:

```
just hil-flash alpha bins/wayfinder-nrf52840/target/thumbv7em-none-eabihf/release/wayfinder-nrf52840
just hil-list
```

`TestMesh::install` (`libs/wayfinder-hil/src/mesh.rs`) is the two-line version of the install; the module's docs carry this caveat so a later test does not build on the mismatch by accident.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-09.

**Correcting the framing above.** The three options I listed were wrong: option 3 is not a proposal, it is the decided design, and the code already says so. Re-reading `adapter.rs`'s `set_auth`:

> A wholesale identity install is exempt: naming a new MAC is exactly what it is for, and `wayfinder-tap` comes up under the new address on the next boot — from the *seed* it derives it from, not from this certificate, **since design 09 §5 made the two the same value by construction**.

And the refusal on the certify-in-place path already carries the remedy verbatim:

> certificate MAC does not match the MAC this node runs under: a certificate's MAC is the address its identity key derives, and this node is still running under an address it persisted before it had an identity. **Restart it on a build that derives its MAC from its seed**, so it comes up under the certified address, then install this again.

`wayfinder-tap` complies: it loads a *seed* (`load_keypair(seed_path)`) and its address is `keypair.derived_mac()` (`bins/wayfinder-tap/src/main.rs:85,154`).

## So the actual defect is narrower

`libs/wayfinder-nrf/src/identity.rs` is the only identity in the workspace that is not seed-derived. It derives a MAC from FICR and persists **a MAC**; there is no seed anywhere on the board. `load_or_init_identity` reads a MAC back, and the adapter's `persist_settings`/`NodeIdentity { seed, cert, trust_anchor }` is not wired on the board at all.

That single fact produces everything reported above, and it is not "SetAuth forgot to update the MAC".

## What should change

**Not** a MAC-update step at `SetAuth` time. Copying the certificate's MAC over the FICR one would be worse in two ways: it makes a field of the installed blob the source of the node's address, where deriving from the seed keeps the two equal *by construction*; and it needs a runtime MAC swap `CentralRouter` does not support (`self_ident` is set in `new`, there is no setter) and which would be a topology event mid-flight — every peer holds the old originator.

The change is to give the board a **seed-derived identity**, so the MAC falls out of the key exactly as it does on a host, and the address takes effect on the **next boot** as the design already specifies.

**One wrinkle that matters: do not seed the key from FICR.** The device ID is a 64-bit factory value and is not secret, so a FICR-derived private key is derivable by anyone who knows the chip's ID. First boot should generate a random seed (the nRF52840 has an RNG) and persist it. FICR can remain the pre-provisioning address for a board that has no identity yet — such a board cannot hold a credential anyway, so `from_ficr`'s stated purpose (a stable, unique, provisioning-free address) is preserved.

## Where it belongs

This is wf-54's territory: persisting a seed *is* what persisting the credential means, and design 20 §4.5 already constrains that blob (the clock checkpoint goes in it, written/loaded/erased together).

A useful consequence: once the board is seed-derived, its natural enrollment path is the empty-seed *certify the identity I already have* case — which is the branch that **does** check the certificate's MAC against the node's, and would have refused this mismatch. So the fix makes an existing guard effective for boards rather than needing a new one.

## Still worth doing on its own

Option 1 from the original description. The wholesale-install path is deliberately exempt from the MAC check, and on a node whose address is *not* seed-derived that exemption silently produces an unusable credential. Refusing when the installed seed's derived MAC is neither the node's current address nor something the node will boot into would have turned this into a stated error rather than a divergence found by reading two RPCs side by side.

---

_Migrated from GitHub issue [#60](https://github.com/benj2468/wayfinder/issues/60), opened by benj2468._
