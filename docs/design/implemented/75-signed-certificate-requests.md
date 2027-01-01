# 75 — A certificate request signed by the key it names

**Status:** Implemented. Accepted in #703 with §6's decision A (a CA refuses
an unsigned request). §7 step 1 (signing) shipped in #717, step 2 (the CA's
check) in the PR that moved this doc here. The fix for wf-urxh.

**Scope:** `wayfinder-auth` (one signing and one verifying function),
`wayfinder-protos` (one field on `SubmitCsrRequest`, one on `GetSecurityStatusResponse`),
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
- The label is new, and no other message this key signs can begin with it.
  The node's Ed25519 key signs these, each under its own domain prefix
  (`libs/wayfinder/src/auth/mod.rs`, the `*_SIG_DOMAIN` constants):

  | Message | Prefix | Who shapes the rest |
  |---|---|---|
  | OGM body | `wf-ogm-sig-v2` | the node |
  | keep-alive | `wf-keepalive-sig-v1` | the node |
  | multicast fan-out | `wf-mcast-fanout-sig-v1` | a digest of a frame the node forwards, so partly a peer |
  | certificate request (`CertReq`) | `wf-certreq-sig-v1` | the node |
  | renewal request (`RenewReq`) | `wf-renewreq-sig-v1` | the node, with a nonce |
  | TLS 1.3 `CertificateVerify` | 64 bytes of `0x20` | the handshake |

  Every one of them starts with a fixed prefix the signer writes before any
  byte a peer can influence: five start `wf-`, which `wayfinder-key-binding-v1`
  does not, and TLS starts with `0x20`, which `w` is not. So no signature the
  node makes for another purpose can be read as a key binding, and a key
  binding cannot be read as any of them. The certificate and revocation bodies
  are signed by the mesh root, not by a node key, and are not in the table. A
  new signed message must keep its own prefix that does not start
  `wayfinder-key-binding-`; step 1's test vector pins this label so a rename
  is visible.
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

message GetSecurityStatusResponse {
  ...
  // This node's key_binding_sig over own_ed_pubkey and own_x_pubkey (64
  // bytes), for a client building a SubmitCsrRequest on the node's behalf.
  // Empty exactly when own_ed_pubkey is.
  bytes own_key_binding_sig = 18;
}
```

`GetSecurityStatus` is a viewer-tier read. The signature is not a secret: it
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
  `CsrOutcome::Rejected("the request is not signed by the key it names; upgrade the node")`.
  This is a rejection and not an `Err`, for the reason given in the comment
  above `check_mac_derives_from`: a rejected request must not clobber a
  legitimate held row.
- Logged at `trace!` and never at `warn!`, because any anonymous caller
  can reach it (`CLAUDE.md`, Logging). The keys are not logged.

`cert approve` (`bins/wayfinder-ctl/src/cert.rs`) runs the same
`verify_key_binding` on the file before it signs. It is the offline door into
the same act, and as the comment in `renew_holder` says, a binding enforced at
one door is not enforced. `approve_csr` verifies the held row's stored signature again before it
signs (§6), so the binding holds of the stored row too, not only of the
request that wrote it.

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
the victim's `GetSecurityStatusResponse` (or a request file) can resend it. Resending it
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
    breaks:
    - Host nodes on an old build cannot renew over `SubmitCsr`, and keep
      their certificate until it expires.
    - Old tooling cannot enroll anything.
    - **A board on a pre-upgrade image cannot be enrolled by relay** if it is
      new or its certificate has lapsed: `csr request` refuses a node that
      reports no signature (§4.3), and the CA refuses the unsigned request
      anyway. Only a board whose certificate is still valid keeps going, by
      renewing over the mesh (`renew_holder`), which proves the key itself
      and is untouched.

    The way out for such a board is to reflash it with a signing image, after
    which `csr request` works as before. The only other one is `cert issue`,
    which this design leaves unchecked (§3), but it takes `--node-seed` and
    derives both keys from it (`bins/wayfinder-ctl/src/cert.rs`, `issue`), so
    it helps only an operator who provisioned the board's seed and still has
    it. There is no door that certifies a board's public keys with no proof,
    and adding one would reopen this bug, so a reflash is the price of A.

    **Observability.** How an operator learns of a refused renewal before
    the certificate expires: the CA logs the rejection only at `trace!` (§4.4), but the
    reason travels back in `CsrOutcome::Rejected`, and the renewing node logs
    it at `warn!` ("certificate renewal failed; will retry",
    `libs/wayfinder-driver/src/driver.rs`, from `renew.rs`) on every retry,
    so it reaches the node's own log and `GetLogs`. The reason text therefore
    says what to do: "the request is not signed by the key it names; upgrade
    the node". An alarm for it is not part of this design: a host node whose
    renewal keeps failing is already a `warn!` per retry, and a CA-side
    count of refusals belongs with wf-ot09's cert-request denial counters.

    Rollout order: tooling and nodes first, CA last, which is the order of
    §7's two PRs.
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
  `key_binding_sig: Option<Vec<u8>>` (`HeldCsr`, which `persistence.rs`
  snapshots; serde derives arrays only up to 32 bytes), so a version-7
  snapshot loads with `None` (`#[serde(default)]`) and the state version does
  not change. `approve_csr` runs `verify_key_binding` on the row, which also
  refuses a stored value that is not 64 bytes. The operator gets an error
  that says to have the node submit again: a re-poll with the row's own
  `(ed, x)` and a valid binding stores that binding on the pending row, since
  only the holder of `ed` can send it. A squatted row (a different X25519 key)
  cannot be healed that way, and expires at `pending_ttl` like any held row.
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
   - Every caller in §4.3 fills it in. Test: the `csr request` file carries a
     signature that verifies. (`enroll.rs` sends it too, but no provider reads
     it yet, so its test is in step 2.)
   - A request file from before this step still parses, as an empty binding,
     so step 2's check is what refuses it.
   - Harmless to ship alone, since no CA reads the field yet.
2. **The CA checks.** Failing tests first, in `authority.rs`:
   - `auto_approve` with `victim-ed + attacker-x` and a signature by the
     attacker's key: rejected, nothing issued.
   - Approval on: the same request is rejected and leaves the held store
     empty, and the victim's own signed request then parks as `Pending`.
   - An unsigned request is rejected under both postures (under decision A).
   - A replayed genuine request yields the victim's own pair and nothing else.
   - `approve_csr` refuses a pre-upgrade held row, and a row whose stored
     signature does not verify.
   - `cert approve` refuses an unsigned or mis-signed file.
   - `AuthorityDataProvider::submit_csr` carries the binding, and the web
     mock records it: the dashboard's enrollment (`enroll.rs`) sends the
     node's own `own_key_binding_sig`.

   Then the check itself, set wf-urxh `completed`, and move this doc to
   `implemented/`.

Every caller in step 1 outside `wayfinder-auth` (driver, ctl, web, protos) is
outside the security lane. Each change there is one argument or one field,
which the PR names.
