---
# wf-5
title: 'Persist certificate-authority state across restarts (issued certs, revocations, held CSRs)'
status: completed
type: task
created_at: 2026-09-28T04:39:16Z
updated_at: 2026-09-28T04:39:18Z
---

> Imported from GitLab wf-3, opened 2026-07-03, closed 2026-08-27.

## Motivation

`CertAuthority` (the provider-mode mesh CA in `wayfinder-server`) keeps its
`issued` cert log, its revoked set, and the `held` CSR store **in memory only**.
A restart clears all of it. The security-critical consequences:

- **The impersonation guard goes dark.** The "a MAC with a still-valid cert
  cannot be re-enrolled under a different key" guard (added in GitLab !33) reads the
  `issued` log. After a restart that log is empty, so for every MAC whose cert
  is still live on the mesh the guard is off — in approval mode this degrades
  the operator's second line of defence; combined with open enrollment it fully
  re-opens the second-live-cert window.
- **Revocations are silently forgotten.** Revocation is the one CA action whose
  whole point is a durable "no". An empty revoked set after restart can
  effectively *un-revoke* a node the operator explicitly ejected, with nothing
  surfacing that it happened.
- **Operational churn.** Every pending approval, uncollected cert, and deny
  tombstone is lost; nodes re-pend and operators re-work approvals.

The root seed is already file-backed (`root_seed_path`) — that is the only
secret and this work does not change it. This issue is about persisting the CA's
*derived operational state* so the guarantees above survive a restart.

## Goals

- Persist the security-critical CA state (issued cert records + revoked set) so
  the impersonation guard and revocations are durable across restarts.
- Persist the `held` CSR store so pending approvals and deny tombstones survive.
- On any load failure, **warn the operator loudly and verbosely, then fail
  closed** — never silently start with an empty authority.
- Maintain an explicit **schema version** and a **migration path**, so a format
  change ships with an encoded migration (or, if none is possible, a precise
  operator-facing explanation of what to do).

## Non-goals (deliberately out of scope)

- Persisting router topology (originator table, link-quality, OGM schedule) —
  ephemeral, re-learned in seconds. Persisting it would be pure over-engineering.
- Persisting the `OgmAuth` neighbor-key cache — a derived performance cache,
  re-derivable from certs.
- Any change to the `no_std` `CentralRouter` core. Persistence is a **host-only
  provider concern** and stays entirely in `wayfinder-server`, consistent with
  the CA already living there. Embedded nodes never link this.
- Encrypting the state at rest. The file holds public keys and cert metadata
  only (no private keys — the seed stays separate). If encryption-at-rest is
  later required, that is a separate, larger effort.

## What persists — tiered

| Tier | State | Why | Loss impact |
|------|-------|-----|-------------|
| **Critical** | `issued` records (MAC, ed_pubkey, not_before, not_after, revoked) | Durable impersonation guard + `ListCerts` | Guard resets → second live cert possible |
| **Critical** | Revoked set (MAC + window) | A revoked node must stay revoked | Revocation silently forgotten (un-revoke) |
| **QoL** | `held` (Pending / Approved(cert) / Denied(reason) + keys + timestamps) | Approvals & deny tombstones survive restart | Recoverable via re-poll, but operator re-works |

Note the revoked set is already carried as the `revoked` flag on the `issued`
records, so persisting `issued` covers both critical tiers.

## Storage design — recommendation

**Atomic snapshot file, not a database.**

- **Recommended serialization: JSON (`serde_json`).** Rationale: the state is
  low-volume (tens of KB even at ~1000 nodes), and a CA's operational state is
  something an operator will want to *audit and, in emergencies, hand-edit or
  hand-migrate*. Human readability outweighs compactness here. RON is a
  reasonable Rust-native alternative (supports comments); `bincode` is rejected —
  compact but opaque, bad for an audit artifact and painful to migrate by hand.
- **When to read:** once, synchronously, at CA construction (`from_config`, when
  a `state_path` is configured), **before the CA serves any request**. A missing
  file is a legitimately fresh CA (start empty, no warning). A *present but
  unreadable* file is the dangerous case and triggers fail-closed.
- **When to write:** after each state *mutation* (issue, approve, deny, revoke,
  and an eviction that actually removed something), gated by a **dirty flag** so
  no-op eviction polls don't rewrite the file. Write is crash-atomic:
  serialize → `state.json.tmp` → `fsync` → `rename()` over `state.json` → `fsync`
  the directory. `rename()` is atomic on POSIX, so a crash mid-write leaves
  either the old or the new file intact, never a torn one.

**Why not sled / redb / SQLite:** the workload is a small mesh, low CSR churn, a
single-threaded writer (the router loop — no concurrent access), and bounded
state. A snapshot rewrite is microseconds and crash-atomic in ~30 lines with no
heavy dependency. A transactional store buys nothing at this scale and adds a
dependency, a schema, and failure modes. Reach for one only if a concrete
high-churn need ever materialises. (Append-only journal + compaction is likewise
rejected — churn doesn't justify it.)

Given atomic `rename` prevents torn writes, an explicit checksum envelope is
**optional** and not recommended for v1 (JSON parse failure already catches the
realistic corruption cases).

## On-disk schema (versioned)

A dedicated, versioned persistence struct — **not** the prost wire types or the
internal `HeldCsr` — so the on-disk format evolves independently of the
management-API wire format.

```rust
/// Bumped on any breaking change to the on-disk layout. A migration must be
/// registered for every N -> N+1 step (see "Versioning & migration").
const CURRENT_STATE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct PersistentCaState {
    /// On-disk schema version. Checked before the body is trusted.
    version: u32,
    /// The mesh this state belongs to; cross-checked against the seed-derived
    /// authority at load so a state file can't be paired with the wrong seed.
    mesh_id: u32,
    /// Every certificate this CA has issued (dedup by MAC), with its validity
    /// window and revocation flag. Backs both the impersonation guard and
    /// ListCerts.
    issued: Vec<IssuedRecord>,
    /// Held CSRs awaiting/at their operator decision.
    held: Vec<HeldRecord>,
}

#[derive(Serialize, Deserialize)]
struct IssuedRecord {
    node_mac: [u8; 6],
    ed_pubkey: [u8; 32],
    not_before: u64,
    not_after: u64,
    revoked: bool,
}

#[derive(Serialize, Deserialize)]
struct HeldRecord {
    node_mac: [u8; 6],
    ed_pubkey: [u8; 32],
    x_pubkey: [u8; 32],
    requested_at: u64,
    status: HeldStatus, // Pending | Approved(cert_bytes) | Denied(reason)
}
```

Timestamps are absolute unix seconds, so all TTL / validity math survives a
restart with no special handling.

## Reading at startup

```rust
fn load(path: &Path, expected_mesh_id: u32) -> Result<PersistentCaState, LoadError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        // No file yet == a legitimately fresh CA. Start empty, no warning.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PersistentCaState::empty(expected_mesh_id)),
        Err(e) => return Err(LoadError::Io(e)),
    };

    // Peek at the version before trusting the rest of the document.
    let peek: VersionPeek = serde_json::from_slice(&bytes)
        .map_err(|e| LoadError::Corrupt { path: path.into(), source: e })?;

    let state = match peek.version {
        v if v == CURRENT_STATE_VERSION =>
            serde_json::from_slice(&bytes).map_err(|e| LoadError::Corrupt { path: path.into(), source: e })?,
        v if v < CURRENT_STATE_VERSION =>
            migrate(&bytes, v)?,                       // run v -> ... -> CURRENT
        v => return Err(LoadError::FromFuture { found: v, supported: CURRENT_STATE_VERSION }),
    };

    if state.mesh_id != expected_mesh_id {
        return Err(LoadError::MeshMismatch { found: state.mesh_id, expected: expected_mesh_id });
    }
    Ok(state)
}
```

`from_config` calls `load` and, on `Err`, logs a verbose `error!` and aborts
startup (fail closed):

```rust
let state = CaState::load(&path, mesh_id).unwrap_or_else(|e| {
    tracing::error!(%path, error = %e, "{}", e.operator_guidance());
    std::process::exit(1); // refuse to serve with an empty/foreign/corrupt authority
});
```

### Load-failure handling — verbose, fail-closed

Every `LoadError` carries an operator-facing, actionable explanation. Examples:

- **Corrupt / unreadable** (parse error, truncation):
  > Failed to parse CA state at `<path>`: `<serde error, line/col>`. The file is
  > unreadable — likely corrupt or truncated. Refusing to start, because
  > starting empty would silently forget issued certificates and revocations.
  > Restore `<path>` from backup, or — to start a genuinely fresh authority on
  > purpose — move the file aside and restart.

- **From a newer binary** (`FromFuture`):
  > CA state at `<path>` is schema version `<found>`, but this build supports up
  > to `<supported>`. It was written by a newer wayfinder. Upgrade this node, or
  > restore a state file this build understands.

- **Migration required but unavailable / failed** (see below):
  > Migrating CA state `<from>` -> `<to>` failed: `<reason>`. This build cannot
  > read the on-disk format. See `docs/ca-state-migrations.md` for manual steps.

- **Mesh mismatch:** wrong state file for this seed — refuse.

## Versioning & migration

- `CURRENT_STATE_VERSION: u32`, embedded in every file.
- Migrations are an **ordered, registered set of pure transforms**, one per
  `N -> N+1` step, applied sequentially. Each operates on a loosely-typed
  `serde_json::Value` (so it isn't tied to the current strongly-typed struct)
  and returns either the upgraded value or a verbose failure reason.

```rust
/// Registered migrations. MIGRATIONS[n] upgrades a version-n document to n+1.
/// Every gap between a shipped version and CURRENT_STATE_VERSION MUST be filled.
static MIGRATIONS: &[fn(Value) -> Result<Value, String>] = &[
    // v1 -> v2: (example) split `key` into `ed_pubkey` + `x_pubkey`
    // migrate_v1_to_v2,
];

fn migrate(bytes: &[u8], from: u32) -> Result<PersistentCaState, LoadError> {
    let mut value: Value = serde_json::from_slice(bytes)
        .map_err(|e| LoadError::Corrupt { source: e, .. })?;
    let mut v = from;
    while v < CURRENT_STATE_VERSION {
        let step = MIGRATIONS.get(v as usize)
            .ok_or(LoadError::NoMigration { from: v, to: v + 1 })?;
        value = step(value).map_err(|reason| LoadError::MigrationFailed { from: v, to: v + 1, reason })?;
        v += 1;
    }
    serde_json::from_value(value).map_err(|e| LoadError::Corrupt { source: e, .. })
}
```

- After a successful migration, the CA **rewrites the file in the current
  format** on its next persist, so the upgrade is a one-time cost.
- A short `docs/ca-state-migrations.md` documents each version and any manual
  steps for cases that can't be auto-migrated.
- Policy: **do not reuse or renumber versions**; every shipped bump gets a
  migration entry, and CI can assert `MIGRATIONS.len() == CURRENT_STATE_VERSION - 1`.

## Writing (atomic, dirty-gated)

```rust
fn persist(&mut self) -> io::Result<()> {
    if !self.dirty { return Ok(()); }
    let tmp = self.path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(&self.snapshot())?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;                 // durable file contents
    }
    fs::rename(&tmp, &self.path)?;      // atomic replace
    if let Some(dir) = self.path.parent() {
        let _ = File::open(dir).and_then(|d| d.sync_all()); // durable rename
    }
    self.dirty = false;
    Ok(())
}
```

- Mutations (`issue`, `approve_csr`, `deny_csr`, `revoke`) set `self.dirty` and
  call `persist()`. `evict_expired` sets `dirty` only if it actually removed an
  entry.
- **Persist-failure policy (decision):** on a `persist()` IO error the in-memory
  mutation has already taken effect but disk is stale. Recommendation: surface
  it loudly — return `Err`/`error!` from the operation so the operator knows the
  change (e.g. a revoke) did **not** durably commit — rather than swallowing it.
  A full write-ahead scheme (persist before apply) is heavier than this snapshot
  model warrants; flag if reviewers disagree.

## Config surface

```rust
// ProviderConfig
/// Path to the CA's persistent state file. Absent => in-memory only
/// (state is lost on restart — today's behaviour). When set, the CA loads it
/// at startup (failing closed on a corrupt/foreign/newer file) and atomically
/// rewrites it on every state change.
#[serde(default)]
pub state_path: Option<String>,
```

Absent ⇒ in-memory, preserving backward compatibility and keeping unit tests
seed-only. This flows through the existing `CertAuthority::from_config`.

## Concurrency

The router loop is single-threaded and owns the `CertAuthority`; the management
API forwards queries to it over a channel. There is no concurrent access to the
state file, so no file locking is needed. (If a future design shares the CA
across tasks, revisit.)

## Open questions / decisions needed

1. **Revocation re-propagation.** Persisting the revoked *set* is
   straightforward. Separately: after a restart, does the CA need to **re-flood**
   those revocations into the mesh (which touches `OgmAuth` on the router), or
   are revocations continuously re-advertised so persistence alone suffices? This
   is the one place CA persistence brushes against router auth state — may be a
   phase 3.
2. **Persist-failure policy** (above): return `Err`/loud log vs. best-effort.
   Recommendation is to surface it.
3. **Held eviction across a long downtime:** a CA down longer than `pending_ttl`
   legitimately drops pending requests on reload (absolute timestamps make this
   automatic). Confirm that's the desired behaviour.

## Testing plan (TDD)

- Round-trip serialize/deserialize for each record type and the envelope.
- **Restart simulation:** build a CA with a `state_path`, issue + revoke + park
  a pending CSR, drop it, reload from the same path, and assert the impersonation
  guard still rejects a different-key reclaim, the revoked flag survives, and the
  pending CSR is still listed.
- **Corrupt file:** a garbage / truncated file fails closed with a `Corrupt`
  error (no silent empty start); a *missing* file starts empty with no error.
- **Version handling:** a file tagged with a future version is rejected
  (`FromFuture`); a file tagged with an older version runs its migration and
  loads; a missing migration yields `NoMigration`.
- **Mesh mismatch:** a state file with a different `mesh_id` is rejected.
- **Atomicity:** temp-then-rename leaves the original intact if the write is
  interrupted before rename (simulate by asserting no partial `state.json`).
- **Dirty gating:** a read-only poll (eviction that removes nothing) does not
  rewrite the file (assert mtime unchanged).

## Phasing (one logical change per MR)

1. **MR 1 — persistence engine + critical tier.** `PersistentCaState`, atomic
   snapshot load/save, `state_path` config, `issued` + revoked persisted,
   versioning + the (initially empty) migration framework, verbose fail-closed
   load handling. Tests above for the critical path.
2. **MR 2 — held tier.** Persist Pending/Approved/Denied so approvals and deny
   tombstones survive restart.
3. **MR 3 (if needed) — revocation re-propagation** after restart, pending the
   decision in open question 1.

---

*Filed from the design discussion on GitLab !33 (operator-approval CSR flow), which
surfaced the restart gap in the newly-added impersonation guard.*

---

_Migrated from GitHub issue [#5](https://github.com/benj2468/wayfinder/issues/5), opened by benj2468._
