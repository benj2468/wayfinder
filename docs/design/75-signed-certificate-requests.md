# 75 — A certificate request signed by the key it names

**Status:** Proposed. The fix for wf-urxh. Two implementation PRs, in the
order of §7, once this merges.

**Scope:** `wayfinder-auth` (one signing and one verifying function),
`wayfinder-protos` (one field on `SubmitCsrRequest`, one on `SecurityStatus`),
the authority's `submit_csr` and the offline `cert approve`, and every caller
that builds a `SubmitCsrRequest`. No change to the certificate format, to the
mesh wire, to `renew_holder` (renewal over the mesh), to `AuthenticateUser`, or
to the enrollment tier's request set.

## 1. Motivation

`SubmitCsr` is answered on the enrollment tier, so anyone can send one. It
names a MAC, an Ed25519 key and an X25519 key, and nothing in it proves that
the sender holds either private key. The MAC must derive from the Ed25519 key
(design 09 §5), so the only free choice an attacker has is the X25519 key. But
that is the key that matters: every member derives its pairwise keys with a
node from the X25519 key in that node's certificate. A certificate binding a
victim's Ed25519 key to an attacker's X25519 key gives the attacker the
victim's pairwise traffic, and encrypted unicast (wf-t4nl) depends on this
binding.

wf-kb4a (#692) closed the live-holder case: a MAC that holds a live
certificate is re-issued only under the X25519 key on file. Two cases are
still open (wf-urxh):

1. **`auto_approve` on.** A victim whose certificate has lapsed, or a node
   that has not enrolled yet, gets a certificate on the spot for whoever names
   its Ed25519 key first, with the X25519 key the caller chose.
2. **Approval on.** The first submitter for a MAC owns its held slot. An
   attacker parks `victim-ed + attacker-x` before the victim submits, and an
   operator who checks the Ed25519 key (the one the dashboard shows, and the
   one the MAC derives from) approves it. The same holds for a revoked holder,
   whose re-admission goes through the queue (`authority.rs`, the
   `revoked_holder` fall-through).

The Ed25519 key is public: every OGM and every certificate carries it. So the
attack needs no access to the victim, only the CA's address and, where one is
set, the enrollment token.

## 2. Why not the handshake key

Design 05 §3.1 item 4 already considered proof of possession through the TLS
handshake, by requiring that `ed_pubkey` equal the key the connection proved.
It was not taken, because it ends **enrolling a node on its behalf**, which is
a supported feature:

- `wayfinderctl csr request` → `csr submit` carries a request file to the CA
  from an operator who has no credential and does not hold the node's seed
  (`bins/wayfinder-ctl/src/csr.rs`, module header).
- The dashboard's enroll action connects to the provider with a throwaway key
  (`bins/wayfinder-web/src/enroll.rs`, `ephemeral`).

This design keeps both. The proof travels inside the request, so whoever
carries it does not have to be the node.

## 3. Goals and non-goals

**Goals.** The CA signs an X25519 key next to an Ed25519 key only when the
holder of that Ed25519 key vouched for the pair. This holds under both
postures, for a new node, a lapsed node and a revoked holder, and through
`cert approve` offline as well. Relayed enrollment keeps working.

**Non-goals.**

- *Freshness.* The proof is a fixed statement, so it can be replayed (§5.2
  says why that is harmless).
- *Who may enroll.* That stays with the enrollment token and the operator.
  This design only decides which X25519 key goes with an Ed25519 key.
- *`AuthenticateUser`.* A session's Ed25519 key is already bound to the
  handshake (wf-68te), and the session holder picks both of its keys.
  Pointing a session at someone else's X25519 key only hurts the session.
- *`cert issue`.* That command runs where the mesh root seed is, and the
  operator who types it is the authority. It is not checked.

## 4. Design

### 4.1 The key binding (`wayfinder-auth`, `key.rs`)

```text
key_binding_sig = Ed25519.sign(seed, "wayfinder-key-binding-v1" || ed_pubkey || x_pubkey)
```

- `Keypair::key_binding_sig(&self) -> [u8; 64]` signs it, and
  `verify_key_binding(ed: &[u8; 32], x: &[u8; 32], sig: &[u8; 64]) -> bool`
  checks it with the existing `verify_signature` (`verify_strict`).
  `no_std`, and heap-free: the message is 88 bytes on the stack.
- The label is new, and it does not prefix any other message this key signs.
  Those are the OGM signature body (binary, built by the node itself), the
  certificate and revocation bodies (signed by the root, not by a node key),
  and TLS 1.3's `CertificateVerify` (64 bytes of `0x20` first). So no other
  signature the node makes can be read as a key binding.
- Ed25519 already hashes the public key into each signature. `ed_pubkey` is
  in the message anyway, so the statement can be read without knowing that.
- There is no MAC, mesh id or timestamp in it. The MAC derives from
  `ed_pubkey`. The mesh is not known to a fresh node, which is exactly the node
  that needs this. A timestamp would buy nothing (§5.2).
- A pinned test vector (seed `[7; 32]`) fixes the label and byte order, as
  the security rules require for a construction with no RFC behind it. It is
  a plain Ed25519 signature over a labelled message, so it adds no new
  primitive.

### 4.2 Wire

```proto
message SubmitCsrRequest {
  ...
  // Ed25519 signature by ed_pubkey over "wayfinder-key-binding-v1" ||
  // ed_pubkey || x_pubkey (64 bytes): the key holder's statement that
  // x_pubkey is its key-agreement key.  A CA refuses a request without one.
  bytes key_binding_sig = 5;
}

message SecurityStatus {
  ...
  // This node's key_binding_sig over own_ed_pubkey and own_x_pubkey (64
  // bytes), for a client building a SubmitCsrRequest on the node's behalf.
  // Empty exactly when own_ed_pubkey is.
  bytes own_key_binding_sig = 18;
}
```

`SecurityStatus` is a viewer-tier read. The signature is not a secret: it
speaks only for keys the same response already reports, and the node chooses
its message, so the read cannot be used to make the node sign anything else.
That is why this needs no new request and no `rpc_table!` entry.

On a board, `RouterView` computes it on demand next to the
`Keypair::from_seed` that `GetSecurityStatus` already runs on every call
(`adapter.rs`, the `identity` binding). An Ed25519 signature costs about one
fixed-base scalar multiplication, which is what `from_seed` already spends, so
this roughly doubles an existing cost rather than adding a new kind of cost,
and it adds no RAM that lasts past the call. No board can measure this until
2027-01-02. If the doubled cost ever shows up on a board, the fix is to cache
the 64 bytes beside the identity-seed slot, written by `set_auth`. That stays
inside the adapter.

### 4.3 Who signs

| Caller | Holds the seed? | Source of the signature |
|---|---|---|
| `wayfinder-driver` `renew.rs` and the two auto-enroll paths in `driver.rs` | yes (`kp`) | `kp.key_binding_sig()` |
| `wayfinderctl auth enroll` (`auth.rs`) | yes | `kp.key_binding_sig()` |
| `wayfinderctl csr request` (`csr.rs`) | no | `status.own_key_binding_sig`, written into the request file |
| `wayfinderctl csr submit` | no | copied from the file |
| dashboard enroll (`enroll.rs`) and its mock | no | `security.own_key_binding_sig` |

`wayfinder_client::Client::submit_csr` takes the signature as one more
argument, so no caller can leave it out without a compile error.
`csr request` refuses a node that reports no signature, and says the node must
be upgraded first. That is the same shape as its refusal of a node whose
address does not derive from its key.

### 4.4 Where the CA checks

In `CertAuthority::submit_csr`, after the token check and after the keys
parse, next to `check_mac_derives_from`, and before anything reads or writes
the held store:

- A `key_binding_sig` that is not 64 bytes is an `Err`, as a malformed key
  already is.
- A signature that does not verify, or one that is missing, gets
  `CsrOutcome::Rejected("the request is not signed by the key it names")`.
  This is a rejection and not an `Err`, for the reason given in the comment
  above `check_mac_derives_from`: a rejected request must not clobber a
  legitimate held row.
- Logged at `trace!` and never at `warn!`, because any anonymous caller
  can reach it (`CLAUDE.md`, Logging). The keys are not logged.

`cert approve` (`bins/wayfinder-ctl/src/cert.rs`) runs the same
`verify_key_binding` on the file before it signs. It is the offline door into
the same act, and as the comment in `renew_holder` says, a binding enforced at
one door is not enforced. `approve_csr` checks only that the held row carries
a signature (§6). Every row written after the upgrade was verified by
`submit_csr` on the way in.

The wf-kb4a live-holder check stays as it is. With signatures, the only party
that can name a second X25519 key under a live holder's Ed25519 key is the
holder itself. The check still catches a holder whose tooling minted a key
that does not derive from its seed, and it costs nothing.

## 5. What an attacker can do afterwards

### 5.1 The two open cases

- **`auto_approve`, lapsed or new victim.** Naming `victim-ed + attacker-x`
  needs a signature by `victim-ed` over `attacker-x`, which only the victim
  can make. The request is rejected and nothing is issued.
- **Approval on, squatting the held slot.** The same rejection, before the
  held store is read, so the attacker parks nothing. The operator's queue can
  only ever hold pairs that their own Ed25519 holder vouched for.

### 5.2 Replay

The signature is a fixed statement about a pair of keys, and anyone who reads
the victim's `SecurityStatus` (or a request file) can resend it. Resending it
asks the CA to certify exactly the pair the victim chose, and a certificate is
public and useless without the private keys. Two things follow:

- Under `auto_approve`, an attacker can make the CA issue the victim's own
  certificate, or re-issue it with a fresh validity window. That was already
  true before this design, it hands the attacker nothing, and the
  `revoked_holder` rule still parks a revoked holder.
- Under approval, an attacker can park the victim's own request in the victim's
  slot. The victim's own submission then matches it (same `ed` and `x`) and
  gets its disposition. An operator approving it admits the right node. This
  is design 05's squatting, made harmless: before, the squatter's row carried
  the squatter's key.

A node's X25519 key derives from the same seed as its Ed25519 key
(`key.rs`, `X25519_DERIVE_LABEL`). So an Ed25519 key never vouches for two
X25519 keys, and an old signature can never contradict a newer one. That is
why the statement needs no freshness.

### 5.3 What is unchanged

- An attacker who holds the enrollment token still enrolls keys of their own.
  The token and the operator decide that.
- An attacker who holds a victim's seed is the victim. Nothing here changes
  that.
- The verify costs the CA tens of microseconds for each anonymous request.
  `EnrollmentLimiter` already meters those requests, and Argon2id on
  `AuthenticateUser` costs far more.

## 6. Migration

- **New client, old CA.** proto3 ignores an unknown field, so this works
  unchanged.
- **Old client, new CA.** The request carries no signature, and the CA cannot
  tell an old client from an attacker. **Decision (Ben's): what the CA does
  with an unsigned request.**
  - **A. Refuse it (recommended).** It is one rule, and it fails closed. What
    breaks is limited: host nodes on an old build cannot renew over
    `SubmitCsr` and keep their certificate until it expires, and old tooling
    cannot enroll. Boards renew over the mesh (`renew_holder`), which proves
    the key and is untouched. Rollout order: tooling and nodes first, CA last,
    which is the order of §7's two PRs.
  - **B. Also accept the handshake key as proof.** An unsigned request is
    accepted when its `ed_pubkey` equals the connection's handshake key, as
    wf-68te does for `AuthenticateUser`. That keeps old host renewals working,
    since they connect with the node's own seed (`renew.rs`), but it is a
    second door kept open for good, and the transport has to pass `peer_key`
    into the authority call. Old relayed enrollment would still break.
  - Not offered: accepting unsigned requests into the queue with a warning.
    That is case 2 of §1 again, with a label on it.
- **Held rows parked before the upgrade** carry no signature, and some of them
  may be squats. Under A, `approve_csr` refuses a held row that the new
  `submit_csr` would have rejected. The held row gains
  `key_binding_sig: Option<[u8; 64]>` (`HeldCsr`, which `persistence.rs`
  snapshots), so a version-7 snapshot loads with `None` (`#[serde(default)]`)
  and the state version does not change. The operator gets an error that says to have the node submit again. Held
  rows expire at `pending_ttl` in any case.
- **Issued rows** are not touched. They are already certificates.

## 7. Implementation

Each step is its own PR, test-first. Both touch keys and the wire, so both
wait for Ben.

1. **Sign everywhere, check nowhere.**
   - `key_binding_sig` and `verify_key_binding`, with the pinned vector and
     the refusal cases (swapped `x`, a different `ed`, one flipped bit).
   - Both proto fields, and `SecurityStatusData`.
   - The adapter reports the signature, with a test that it verifies and is
     empty with no seed.
   - Every caller in §4.3 fills it in. Tests: the `csr request` file carries a
     signature that verifies, and the web mock and `enroll.rs` pass it
     through.
   - Harmless to ship alone, since no CA reads the field yet.
2. **The CA checks.** Failing tests first, in `authority.rs`:
   - `auto_approve` with `victim-ed + attacker-x` and a signature by the
     attacker's key: rejected, nothing issued.
   - Approval on: the same request is rejected and leaves the held store
     empty, and the victim's own signed request then parks as `Pending`.
   - An unsigned request is rejected under both postures (under decision A).
   - A replayed genuine request yields the victim's own pair and nothing else.
   - `approve_csr` refuses a pre-upgrade held row.
   - `cert approve` refuses an unsigned or mis-signed file.

   Then the check itself, set wf-urxh `completed`, and move this doc to
   `implemented/`.

Every caller in step 1 outside `wayfinder-auth` (driver, ctl, web, protos) is
outside the security lane. Each change there is one argument or one field,
which the PR names.
