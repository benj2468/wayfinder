---
# wf-68te
title: 'fix(auth): a login does not prove it holds the session key it names'
status: draft
type: bug
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-24T03:38:43Z
updated_at: 2026-12-24T03:38:43Z
---

`AuthenticateUser` takes the session's `ed_pubkey` from the request, and nothing proves the caller holds that key. wf-05f4 closed the cases the authority can see: a key on file for a device or another account is refused, and so is the authority's own. A key that is **not in this authority's log** still passes, such as that of a device certified offline with `wayfinderctl cert`, or by another holder of the mesh root.

**What follows.** Any account, a viewer's included, can get such a device revoked:

1. Log in naming the device's public key. The device's MAC is derived from it, so the session certificate is for the device's address.
2. Have the account's sessions revoked, for example by an admin disabling the account.
3. The authority signs a revocation of that address, which nodes apply to the device's real certificate.

Found by reading the code while fixing wf-05f4 (`authenticate_user` in `libs/wayfinder-server/src/authority.rs`). The path for an unlogged device has not been run end to end; wf-05f4 reproduced the same consequence for a device in the log.

**Fix.** The login proves it holds the session key, by a signature with it over something the authority can tie to this one login. A signature over the request alone could be recorded and replayed. This changes the wire, so it **needs a design doc first**: what is signed, how an older client is answered, and whether `x_pubkey` is bound by the same proof.

**Done when** a login naming a key the caller cannot sign with is refused before a certificate is minted, whether or not the key is in the log, with a test for a device certified offline.
