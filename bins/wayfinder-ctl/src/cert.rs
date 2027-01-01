//! Certificate-authority tooling — the operator-side half of mesh enrollment
//! that needs no running node: a 32-byte identity/root seed, a 156-byte
//! [`MembershipCert`], and a 36-byte [`TrustAnchor`].
//!
//! Everything here writes files on the *operator's* box, never onto a node.
//! Provisioning a node is [`crate::csr`]'s job and goes over the management API
//! (`SetAuth`), because a node may be a board with no filesystem to write to —
//! see the root `CLAUDE.md` rule. So the artifacts below are inputs an operator
//! carries: to `csr install`, or to a `wayfinder-tap` config the operator
//! themselves points at them.

use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::bail;
use clap::Subcommand;
use interfaces::frame::Mac;
use wayfinder_auth::Authority;
use wayfinder_auth::CERT_FLAG_ADMIN;
use wayfinder_auth::CERT_FLAG_MEMBER;
use wayfinder_auth::CERT_FLAG_USER;
use wayfinder_auth::CERT_FLAG_VIEWER;
use wayfinder_auth::Keypair;
use wayfinder_auth::MembershipCert;
use wayfinder_auth::TrustAnchor;
use wayfinder_protos::wayfinder::v1alpha::SubmitCsrRequest;
use zerocopy::IntoBytes;

use crate::parse_mac6;

/// Length of a serialized [`MembershipCert`] on disk.
const CERT_LEN: usize = core::mem::size_of::<MembershipCert>();

/// Length of a raw Ed25519 identity or mesh-root seed on disk.
const SEED_LEN: usize = 32;

/// Offline certificate-authority and node-identity operations.
#[derive(Subcommand, Debug)]
pub enum CertCommand {
    /// Generate a 32-byte identity seed and print its public keys.
    ///
    /// An operator-side artifact: a `wayfinder-tap` can be pointed at it via
    /// `AuthConfig.seed_path`, but nothing here installs it onto a node — a
    /// node that mints its own identity is enrolled through `csr request`
    /// instead, and never needs this.
    Keygen {
        /// Where to write the 32-byte seed. Refused if the file exists.
        #[arg(long)]
        out_seed: Option<PathBuf>,
    },

    /// Initialise a mesh certificate authority: take (or generate) a root seed
    /// and write the public trust anchor every member verifies against.
    InitCa {
        /// Mesh id (decimal, or `0x`-prefixed hex).
        #[arg(long, value_parser = parse_u32)]
        mesh_id: u32,
        /// Use an existing 32-byte root seed from this file.
        #[arg(long, conflicts_with = "generate")]
        seed: Option<PathBuf>,
        /// Generate a fresh root seed instead of reading one.
        #[arg(long, requires = "out_seed")]
        generate: bool,
        /// Where to write a generated root seed (with `--generate`). Refused if
        /// the file exists.
        #[arg(long)]
        out_seed: Option<PathBuf>,
        /// Where to write the trust anchor.
        #[arg(long)]
        out_anchor: PathBuf,
    },

    /// Issue a membership certificate binding a node MAC to its keys, signed by
    /// the mesh root.
    Issue {
        /// The mesh root seed file (kept secret on the CA host).
        #[arg(long)]
        ca_seed: PathBuf,
        /// Mesh id (decimal, or `0x`-prefixed hex); must match the CA's mesh.
        #[arg(long, value_parser = parse_u32)]
        mesh_id: u32,
        /// The node's MAC, e.g. `02:00:00:00:00:09`. A certificate's MAC *is*
        /// the address its identity key derives (the same derivation
        /// `wayfinder-tap` applies at startup), so this is a cross-check on
        /// `--node-seed` rather than an override: naming any other address is
        /// refused, because no node would honour the result. Leave it out
        /// unless you want the check — passing it asserts "this seed belongs to
        /// the node at that address", which is the one thing the tool cannot
        /// work out for itself.
        #[arg(long)]
        mac: Option<String>,
        /// The node's 32-byte identity seed file (its public keys are bound).
        #[arg(long)]
        node_seed: PathBuf,
        /// Validity window start (unix seconds).
        ///
        /// Also decides whether an outstanding revocation cancels this
        /// certificate: a record cancels only certificates issued at or before
        /// its own instant.  Re-issuing for a re-admitted node therefore needs
        /// a `not_before` *after* the revocation, or the new certificate is
        /// cancelled the moment a peer holding the record sees it.
        #[arg(long)]
        not_before: u64,
        /// Validity window end (unix seconds).  Keep it short — expiry is the
        /// passive revocation mechanism.
        #[arg(long)]
        not_after: u64,
        /// Where to write the certificate.
        #[arg(long)]
        out_cert: PathBuf,
        /// Also grant the management-administration capability: the holder may
        /// invoke privileged management-API operations (revocation, runtime
        /// reconfiguration, CSR approval), not merely route.
        ///
        /// Required to reach the management API of an *enrolled* node at all —
        /// once a node holds a trust anchor, a plain membership cert is refused
        /// (see `decide_access` in `wayfinder-server`). Grant it to operator
        /// identities and to tooling that manages a node, never to a routine
        /// member whose only job is to carry traffic.
        #[arg(long)]
        admin: bool,
        /// Instead grant the read-only management capability: the holder may
        /// invoke the management API's queries (routing table, link quality,
        /// metrics) and none of its mutations or secrets. The node's log ring
        /// is an administrator's read, not a viewer's.
        ///
        /// A capability of its own, not the absence of `--admin`: an ordinary
        /// membership cert reaches nothing on an enrolled node's management
        /// API, which is deliberate, since every node on the mesh holds one.
        /// Mutually exclusive with `--admin`, which subsumes it.
        #[arg(long, conflicts_with = "admin")]
        viewer: bool,
    },

    /// Decode and print a seed, certificate, or trust-anchor file.
    ///
    /// The file's length decides how it is read, so the three artifacts this
    /// tooling writes are all readable with one command and none of them needs
    /// an extension to say what it is.
    Show {
        /// A seed (32 bytes), cert (156 bytes) or trust-anchor (36 bytes) file.
        ///
        /// A seed is summarised by the public keys and MAC it derives, never
        /// by its own bytes — which is what makes running this on a secret
        /// safe, and is how an operator reads the `--node-key` of a provider
        /// that derives its own certificate and so has none on disk.
        file: PathBuf,
    },

    /// Sign a certificate for a CSR file, without ever needing the requesting
    /// node's private seed.
    ///
    /// The middle step of enrolling a node that cannot reach the provider over
    /// any network: `csr request` writes the CSR at the node, the file travels
    /// out-of-band (email, a USB stick, a courier), this signs it wherever the
    /// mesh root key lives, and the resulting certificate travels back to
    /// `csr install`. Nothing in that chain needs the two ends to be mutually
    /// reachable — which is the whole point, and what online `enroll` cannot do.
    Approve {
        /// The mesh root seed file (kept secret on the CA host).
        #[arg(long)]
        ca_seed: PathBuf,
        /// Mesh id (decimal, or `0x`-prefixed hex); must match the CA's mesh.
        #[arg(long, value_parser = parse_u32)]
        mesh_id: u32,
        /// The CSR file `csr request` produced at the node.
        #[arg(long)]
        request: PathBuf,
        /// Validity window start (unix seconds).
        ///
        /// Also decides whether an outstanding revocation cancels this
        /// certificate: a record cancels only certificates issued at or before
        /// its own instant.  Re-issuing for a re-admitted node therefore needs
        /// a `not_before` *after* the revocation, or the new certificate is
        /// cancelled the moment a peer holding the record sees it.
        #[arg(long)]
        not_before: u64,
        /// Validity window end (unix seconds).
        #[arg(long)]
        not_after: u64,
        /// Where to write the certificate.
        #[arg(long)]
        out_cert: PathBuf,
        /// Grant the management-administration capability. See `cert issue
        /// --admin`.
        #[arg(long)]
        admin: bool,
        /// Grant the read-only management capability. See `cert issue
        /// --viewer`.
        #[arg(long, conflicts_with = "admin")]
        viewer: bool,
    },
}

/// Run an offline `cert` subcommand.
pub fn run(cmd: CertCommand) -> anyhow::Result<()> {
    match cmd {
        CertCommand::Keygen { out_seed } => keygen(&out_seed),
        CertCommand::InitCa {
            mesh_id,
            seed,
            generate,
            out_seed,
            out_anchor,
        } => init_ca(mesh_id, seed, generate, out_seed, &out_anchor),
        CertCommand::Issue {
            ca_seed,
            mesh_id,
            mac,
            node_seed,
            not_before,
            not_after,
            out_cert,
            admin,
            viewer,
        } => issue(
            &ca_seed, mesh_id, &mac, &node_seed, not_before, not_after, &out_cert, admin, viewer,
        ),
        CertCommand::Show { file } => show(&file),
        CertCommand::Approve {
            ca_seed,
            mesh_id,
            request,
            not_before,
            not_after,
            out_cert,
            admin,
            viewer,
        } => approve(
            &ca_seed, mesh_id, &request, not_before, not_after, &out_cert, admin, viewer,
        ),
    }
}

/// Generate and write a node identity seed, printing its public keys.
fn keygen(out_seed: &Option<PathBuf>) -> anyhow::Result<()> {
    let seed: [u8; 32] = rand::random();
    if let Some(out_seed) = out_seed {
        write_secret(out_seed, &seed)?;
        println!("wrote identity seed to {}", out_seed.display());
    }
    let kp = Keypair::from_seed(&seed);
    println!("  ed25519: {}", hex(&kp.ed_pubkey()));
    println!("  x25519:  {}", hex(&kp.x_pubkey()));
    Ok(())
}

/// Build an authority and write its public trust anchor.
fn init_ca(
    mesh_id: u32,
    seed: Option<PathBuf>,
    generate: bool,
    out_seed: Option<PathBuf>,
    out_anchor: &Path,
) -> anyhow::Result<()> {
    let root_seed: [u8; 32] = match (seed, generate) {
        (Some(path), false) => read_seed(&path)?,
        (None, true) => {
            let s: [u8; 32] = rand::random();
            // `requires = "out_seed"` guarantees this is Some.
            #[expect(
                clippy::expect_used,
                reason = "clap's `requires = \"out_seed\"` on --generate guarantees this is Some"
            )]
            let out = out_seed.expect("--generate requires --out-seed");
            write_secret(&out, &s)?;
            println!("wrote root seed to {}", out.display());
            s
        }
        _ => bail!("provide exactly one of --seed <file> or --generate"),
    };

    let authority = Authority::from_seed(&root_seed, mesh_id);
    let anchor = authority.trust_anchor();
    std::fs::write(out_anchor, anchor.to_bytes())
        .with_context(|| format!("writing trust anchor to {}", out_anchor.display()))?;
    println!("wrote trust anchor to {}", out_anchor.display());
    println!("  mesh_id: {:#x}", anchor.mesh_id);
    println!("  root ed25519: {}", hex(&anchor.root_pubkey));
    Ok(())
}

/// Issue a membership certificate for a node.
#[allow(clippy::too_many_arguments)]
fn issue(
    ca_seed: &Path,
    mesh_id: u32,
    mac: &Option<String>,
    node_seed: &Path,
    not_before: u64,
    not_after: u64,
    out_cert: &Path,
    admin: bool,
    viewer: bool,
) -> anyhow::Result<()> {
    if not_after <= not_before {
        bail!("--not-after ({not_after}) must be greater than --not-before ({not_before})");
    }
    let authority = Authority::from_seed(&read_seed(ca_seed)?, mesh_id);
    let node = Keypair::from_seed(&read_seed(node_seed)?);
    // The subject is a *function* of the key (design 09 §5), so `--mac` is a
    // cross-check on `--node-seed` rather than an override: a mismatch means
    // one of the two is wrong, and honouring it would mint a certificate every
    // node on the mesh refuses.
    let derived = node.derived_mac();
    if let Some(spelled) = mac {
        let named = Mac(parse_mac6(spelled)?);
        if named != derived {
            bail!(
                "--mac {} is not the address --node-seed derives ({}); a certificate's \
                 MAC must be the address its identity key derives, so either drop --mac \
                 or check you named the right seed",
                crate::output::format_mac(&named.0),
                crate::output::format_mac(&derived.0),
            );
        }
    }
    let mac = derived;

    let cert = issue_with_flags(
        &authority,
        mac,
        node.ed_pubkey(),
        node.x_pubkey(),
        not_before,
        not_after,
        admin,
        viewer,
    )?;
    write_cert_with_summary(
        out_cert, &cert, mesh_id, mac, not_before, not_after, admin, viewer,
    )
}

/// Sign a certificate under the correct capability: plain membership, admin,
/// or read-only viewer. Shared by `issue` (which derives `mac`/pubkeys from a
/// node seed it holds) and `approve` (which takes them from a CSR file
/// instead, never seeing that seed).
///
/// Distinct calls rather than a flags argument: a capability is a privilege
/// grant, and the constructor's name is what says so at every call site that
/// has one. `issue_user_cert` also stamps `CERT_FLAG_USER`, which is why the
/// viewer path uses it — a read-only credential is a person's, not a device's.
///
/// `admin` and `viewer` are mutually exclusive: the CLI enforces that with
/// `conflicts_with`, but this is also called directly (tests, and any future
/// caller), so the same rule is checked again here rather than trusted to
/// clap — silently picking one of two conflicting capability grants would be
/// the wrong failure mode for a security-relevant choice.
#[allow(clippy::too_many_arguments)]
fn issue_with_flags(
    authority: &Authority,
    mac: Mac,
    ed_pubkey: [u8; 32],
    x_pubkey: [u8; 32],
    not_before: u64,
    not_after: u64,
    admin: bool,
    viewer: bool,
) -> anyhow::Result<MembershipCert> {
    if admin && viewer {
        bail!("--admin and --viewer are mutually exclusive; a cert cannot carry both");
    }
    // The live authority refuses the same keys at its own doors (issue #103).
    if wayfinder_auth::validate_x25519_pubkey(&x_pubkey).is_err() {
        bail!(
            "the x25519 key is a low-order point, so any key agreement with it is public; \
             a certificate carrying it cannot be issued"
        );
    }
    Ok(if admin {
        authority.issue_user_cert(mac, ed_pubkey, x_pubkey, not_before, not_after, true)
    } else if viewer {
        authority.issue_user_cert(mac, ed_pubkey, x_pubkey, not_before, not_after, false)
    } else {
        authority.issue_cert(mac, ed_pubkey, x_pubkey, not_before, not_after)
    })
}

/// Write a signed certificate to disk and print the same summary shape
/// `issue`/`approve` both report.
#[allow(clippy::too_many_arguments)]
fn write_cert_with_summary(
    out_cert: &Path,
    cert: &MembershipCert,
    mesh_id: u32,
    mac: Mac,
    not_before: u64,
    not_after: u64,
    admin: bool,
    viewer: bool,
) -> anyhow::Result<()> {
    std::fs::write(out_cert, cert.as_bytes())
        .with_context(|| format!("writing certificate to {}", out_cert.display()))?;
    println!("wrote certificate to {}", out_cert.display());
    println!("  mesh_id:    {mesh_id:#x}");
    println!("  node_mac:   {}", crate::output::format_mac(&mac.0));
    println!(
        "  valid:      {} .. {}",
        crate::output::format_timestamp(not_before),
        crate::output::format_timestamp(not_after)
    );
    // Printed only when set: a line reading "admin: false" on every ordinary
    // cert would train the reader to skip the one line that matters.
    if admin {
        println!("  capability: management-administration (admin)");
    } else if viewer {
        println!("  capability: read-only management (viewer)");
    }
    Ok(())
}

/// Sign a certificate for a `request`-produced CSR file, without ever seeing
/// the requesting node's private seed.
#[allow(clippy::too_many_arguments)]
fn approve(
    ca_seed: &Path,
    mesh_id: u32,
    request: &Path,
    not_before: u64,
    not_after: u64,
    out_cert: &Path,
    admin: bool,
    viewer: bool,
) -> anyhow::Result<()> {
    if not_after <= not_before {
        bail!("--not-after ({not_after}) must be greater than --not-before ({not_before})");
    }
    let bytes =
        std::fs::read(request).with_context(|| format!("reading request {}", request.display()))?;
    let req: SubmitCsrRequest =
        serde_json::from_slice(&bytes).context("request file is not valid JSON")?;

    // `enrollment_token` is meaningful only to a live provider checking it
    // against a configured value; here, the operator's decision to run
    // `approve` at all *is* the authorization, so it is read but never
    // enforced.
    let _ = &req.enrollment_token;

    let mac: [u8; 6] = req
        .node_mac
        .try_into()
        .map_err(|_| anyhow::anyhow!("request node_mac must be exactly 6 bytes"))?;
    let ed_pubkey: [u8; 32] = req
        .ed_pubkey
        .try_into()
        .map_err(|_| anyhow::anyhow!("request ed_pubkey must be exactly 32 bytes"))?;
    let x_pubkey: [u8; 32] = req
        .x_pubkey
        .try_into()
        .map_err(|_| anyhow::anyhow!("request x_pubkey must be exactly 32 bytes"))?;
    let mac = Mac(mac);
    // The same binding `issue` cross-checks, applied to a request this operator
    // did not build. Nothing else checks this file — running `approve` *is* the
    // authorization — so a request from an older client, or one edited on its
    // way through email or a USB stick, is caught only here.
    let derived = wayfinder_auth::derive_mac(&ed_pubkey);
    if mac != derived {
        bail!(
            "this request names {} but its identity key derives {}; a certificate's \
             MAC must be the address its key derives, so this request cannot be \
             approved as it stands",
            crate::output::format_mac(&mac.0),
            crate::output::format_mac(&derived.0),
        );
    }

    // The key binding (design 75 §4.4): the same check a provider's
    // `SubmitCsr` runs, since this is the offline door into the same act.
    let signed = <[u8; 64]>::try_from(req.key_binding_sig.as_slice())
        .is_ok_and(|sig| wayfinder_auth::verify_key_binding(&ed_pubkey, &x_pubkey, &sig));
    if !signed {
        bail!(
            "this request is not signed by the key it names, so nothing shows its \
             X25519 key is the node's; have the node (upgraded, if it is older than \
             design 75) write the request again with `csr request`"
        );
    }

    let authority = Authority::from_seed(&read_seed(ca_seed)?, mesh_id);
    let cert = issue_with_flags(
        &authority, mac, ed_pubkey, x_pubkey, not_before, not_after, admin, viewer,
    )?;
    write_cert_with_summary(
        out_cert, &cert, mesh_id, mac, not_before, not_after, admin, viewer,
    )
}

/// Decode a seed, cert or trust-anchor file by length and print its fields.
fn show(file: &Path) -> anyhow::Result<()> {
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    print!(
        "{}",
        describe(&bytes).with_context(|| format!("reading {}", file.display()))?
    );
    Ok(())
}

/// Render the human-readable summary of one of the three raw-byte files this
/// tooling produces, dispatching on length.
///
/// Split from [`show`] so the formatting is testable without capturing the
/// process's stdout — the seed case in particular carries an assertion worth
/// having in the suite rather than in a reviewer's head: that it prints the
/// public halves and never the secret one.
fn describe(bytes: &[u8]) -> anyhow::Result<String> {
    use core::fmt::Write as _;

    let mut out = String::new();
    match bytes.len() {
        CERT_LEN => {
            let cert =
                MembershipCert::from_bytes(bytes).context("file is not a valid membership cert")?;
            writeln!(out, "membership certificate ({} bytes)", bytes.len())?;
            writeln!(out, "  mesh_id:    {:#x}", cert.mesh_id.get())?;
            writeln!(
                out,
                "  node_mac:   {}",
                crate::output::format_mac(&cert.node_mac)
            )?;
            writeln!(out, "  ed25519:    {}", hex(&cert.ed_pubkey))?;
            writeln!(out, "  x25519:     {}", hex(&cert.x_pubkey))?;
            writeln!(
                out,
                "  valid:      [{}, {}] unix",
                cert.not_before.get(),
                cert.not_after.get()
            )?;
            writeln!(out, "  capability: {}", describe_flags(cert.flags))?;
        }
        // A 32-byte file is an identity or root seed. Summarised by what it
        // *derives*, because that is the whole of what an operator needs from
        // it and none of it is secret: the Ed25519 key a client pins with
        // `--node-key`, the X25519 key peers agree with, and the MAC the node
        // will route under (design 09 §5 makes the address a function of the
        // key, so this is the only address a certificate may name).
        //
        // Reachable for the mesh *root* seed too, where the pair printed is
        // the root's own — the same key a trust anchor carries. That is not a
        // leak: an anchor is public by construction and handed to every member.
        SEED_LEN => {
            #[expect(
                clippy::expect_used,
                reason = "the match arm is exactly the 32-byte case"
            )]
            let seed: [u8; 32] = bytes
                .try_into()
                .expect("a 32-byte slice is a 32-byte array");
            let keypair = Keypair::from_seed(&seed);
            writeln!(out, "identity seed ({} bytes, secret)", bytes.len())?;
            writeln!(
                out,
                "  node_mac:   {}",
                crate::output::format_mac(&keypair.derived_mac().0)
            )?;
            writeln!(out, "  ed25519:    {}", hex(&keypair.ed_pubkey()))?;
            writeln!(out, "  x25519:     {}", hex(&keypair.x_pubkey()))?;
        }
        _ => {
            let anchor = TrustAnchor::from_bytes(bytes)
                .context("file is not a 32-byte seed, a 156-byte cert, or a valid trust anchor")?;
            writeln!(out, "trust anchor ({} bytes)", bytes.len())?;
            writeln!(out, "  mesh_id:      {:#x}", anchor.mesh_id)?;
            writeln!(out, "  root ed25519: {}", hex(&anchor.root_pubkey))?;
        }
    }
    Ok(out)
}

/// Render a certificate's signed capability bits for `cert show`.
///
/// Unlike `issue`, which prints a capability line only when there is one to
/// print, `show` prints this unconditionally: someone running `show` is asking
/// what a certificate *is*, and "none (routing membership only)" is the answer
/// most worth being explicit about — it is what an ordinary node holds, and it
/// is what reaches nothing on an enrolled node's management API.
fn describe_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & CERT_FLAG_ADMIN != 0 {
        parts.push("management-administration (admin)");
    }
    if flags & CERT_FLAG_VIEWER != 0 {
        parts.push("read-only management (viewer)");
    }
    if flags & CERT_FLAG_USER != 0 {
        parts.push("user session, not a device");
    }
    if flags & CERT_FLAG_MEMBER != 0 {
        parts.push("mesh device (member)");
    }
    if parts.is_empty() {
        // Not the same as a device certificate, and the difference is the one
        // an operator is most likely to be staring at: a certificate issued
        // before `CERT_FLAG_MEMBER` existed carries no capability at all, so
        // its holder cannot obtain a VPN credential until it is reissued.
        // Rendering both as "routing membership only" hid exactly that.
        return "none (predates the member capability; reissue to grant it)".into();
    }
    parts.join(", ")
}

/// Refuse a certificate and trust anchor that describe different meshes.
///
/// The pair is installed together and the node verifies one against the other,
/// so a mismatch here is a node that would come up unable to validate its own
/// certificate — worth catching while the operator still has both filenames in
/// front of them.
pub(crate) fn check_mesh_match(cert: &MembershipCert, anchor: &TrustAnchor) -> anyhow::Result<()> {
    if cert.mesh_id.get() != anchor.mesh_id {
        bail!(
            "cert mesh_id {:#x} does not match trust anchor mesh_id {:#x}",
            cert.mesh_id.get(),
            anchor.mesh_id
        );
    }
    Ok(())
}

/// A certificate and trust anchor validated as a pair, with the exact bytes to
/// transmit.
///
/// `bytes` are the files as read, not a re-encoding of the parsed values:
/// round-tripping through [`MembershipCert`]/[`TrustAnchor`] would only add a
/// way for what was checked and what is sent to disagree.
#[derive(Debug)]
pub(crate) struct Credential {
    /// The parsed certificate, for reporting what was installed.
    pub cert: MembershipCert,
    /// The parsed trust anchor, for reporting which mesh it belongs to.
    pub anchor: TrustAnchor,
    /// The certificate file's bytes, as sent to the node.
    pub cert_bytes: Vec<u8>,
    /// The trust-anchor file's bytes, as sent to the node.
    pub anchor_bytes: Vec<u8>,
}

/// Read a certificate and trust-anchor pair, refusing anything malformed or
/// cross-mesh before a caller transmits it.
///
/// Shared by `auth set` and `csr install`, which are the same `SetAuth` call
/// with and without a seed. Both need the identical seven steps — parse each,
/// cross-check the mesh, keep the raw bytes — and having written them twice is
/// how the two would drift on the credential-install path, which is the one
/// path where a divergence is least survivable. A swapped `--cert`/
/// `--trust-anchor` pair is named as such here rather than surfacing as a
/// remote rejection.
///
/// Each file is read once; the earlier shape read every file twice.
pub(crate) fn read_credential(cert: &Path, trust_anchor: &Path) -> anyhow::Result<Credential> {
    let cert_bytes =
        std::fs::read(cert).with_context(|| format!("reading cert {}", cert.display()))?;
    let parsed_cert = MembershipCert::from_bytes(&cert_bytes).ok_or_else(|| {
        anyhow::anyhow!(
            "cert {} is not a valid {CERT_LEN}-byte membership certificate",
            cert.display()
        )
    })?;
    let anchor_bytes = std::fs::read(trust_anchor)
        .with_context(|| format!("reading trust anchor {}", trust_anchor.display()))?;
    let parsed_anchor = TrustAnchor::from_bytes(&anchor_bytes)
        .ok_or_else(|| anyhow::anyhow!("{} is not a valid trust anchor", trust_anchor.display()))?;
    check_mesh_match(&parsed_cert, &parsed_anchor)?;
    Ok(Credential {
        cert: parsed_cert,
        anchor: parsed_anchor,
        cert_bytes,
        anchor_bytes,
    })
}

/// Read a 32-byte seed file.  `pub(crate)` so `enroll` can reuse an
/// already-written identity seed on a retry instead of minting a new one.
pub(crate) fn read_seed(path: &Path) -> anyhow::Result<[u8; 32]> {
    let bytes = std::fs::read(path).with_context(|| format!("reading seed {}", path.display()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("seed {} must be exactly 32 bytes", path.display()))
}

/// Write secret key material to a new file, readable only by its owner where
/// supported.
///
/// Refuses to replace a file that is already there. What it writes is generated
/// on the spot and exists nowhere else, so what it would replace may be the only
/// copy too: overwriting a mesh's root seed orphans every certificate it issued.
pub(crate) fn write_secret(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // At creation rather than afterwards, so the secret is never on disk under
    // the umask's wider mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
            "{} already exists, and replacing a key cannot be undone: \
             move it away first, or name another file",
            path.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("writing {}", path.display())),
    };
    if let Err(e) = file.write_all(bytes) {
        // Ours, and holding part of a key at most: left behind, it would only
        // stop the retry.
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}

/// Lower-case hex of a byte slice.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a `u32` accepting decimal or a `0x`-prefixed hex literal (for mesh ids).
pub(crate) fn parse_u32(s: &str) -> Result<u32, std::num::ParseIntError> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => s.parse::<u32>(),
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    /// Offline issuance refuses an X25519 key on a low-order point, for the
    /// same reason the live authority does (issue #103). `issue_with_flags` is
    /// the one path both `issue` and `approve` sign through, so this covers
    /// a hand-carried request that was built wrong or edited in transit.
    #[test]
    fn issuing_refuses_a_low_order_x25519_key() {
        let authority = Authority::from_seed(&[7u8; 32], 42);
        let node = Keypair::from_seed(&[9u8; 32]);
        let err = issue_with_flags(
            &authority,
            node.derived_mac(),
            node.ed_pubkey(),
            [0u8; 32],
            0,
            1000,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("x25519"), "got: {err}");
    }

    /// A truncated/corrupt seed file must surface a clean `Err`, not panic —
    /// `read_seed` is reused on the `enroll` retry path, which reads whatever
    /// is already on disk without knowing in advance that it's well-formed.
    #[test]
    fn read_seed_rejects_wrong_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        std::fs::write(&path, [0u8; 10]).unwrap();

        let err = read_seed(&path).unwrap_err();
        assert!(err.to_string().contains("32 bytes"), "got: {err}");
    }

    /// `approve` consuming a CSR file must sign exactly the same certificate
    /// `issue` would for equivalent inputs — the whole point of factoring both
    /// onto one issuance path.
    ///
    /// The CSR is built here from the node's public keys alone, which is the
    /// shape `csr request` delivers: an operator carrying a request to the CA
    /// holds the node's public halves and nothing else. `issue`, which needs
    /// the private seed, is the comparison — so this pins that the key-only
    /// path loses nothing.
    #[test]
    fn approve_matches_issue_for_equivalent_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[7u8; 32]).unwrap();
        let node_seed_path = dir.path().join("node.seed");
        write_secret(&node_seed_path, &[9u8; 32]).unwrap();

        let out_cert_issue = dir.path().join("issue.cert");
        issue(
            &ca_seed_path,
            42,
            &None,
            &node_seed_path,
            0,
            1000,
            &out_cert_issue,
            false,
            false,
        )
        .unwrap();

        let node = Keypair::from_seed(&read_seed(&node_seed_path).unwrap());
        let out_request = dir.path().join("req.json");
        std::fs::write(
            &out_request,
            serde_json::to_vec(&SubmitCsrRequest {
                node_mac: node.derived_mac().0.to_vec(),
                ed_pubkey: node.ed_pubkey().to_vec(),
                x_pubkey: node.x_pubkey().to_vec(),
                enrollment_token: String::new(),
                key_binding_sig: node.key_binding_sig().to_vec(),
            })
            .unwrap(),
        )
        .unwrap();

        let out_cert_approve = dir.path().join("approve.cert");
        approve(
            &ca_seed_path,
            42,
            &out_request,
            0,
            1000,
            &out_cert_approve,
            false,
            false,
        )
        .unwrap();

        assert_eq!(
            std::fs::read(&out_cert_issue).unwrap(),
            std::fs::read(&out_cert_approve).unwrap()
        );
    }

    /// The same equivalence holds with `--admin`/`--viewer` set: `approve`'s
    /// own threading of those flags into `issue_with_flags` is otherwise
    /// unexercised, since every other `approve` test above leaves both false.
    #[test]
    fn approve_matches_issue_for_admin_and_viewer_capabilities() {
        for (admin, viewer) in [(true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let ca_seed_path = dir.path().join("ca.seed");
            write_secret(&ca_seed_path, &[7u8; 32]).unwrap();
            let node_seed_path = dir.path().join("node.seed");
            write_secret(&node_seed_path, &[9u8; 32]).unwrap();

            let out_cert_issue = dir.path().join("issue.cert");
            issue(
                &ca_seed_path,
                42,
                &None,
                &node_seed_path,
                0,
                1000,
                &out_cert_issue,
                admin,
                viewer,
            )
            .unwrap();

            let node = Keypair::from_seed(&read_seed(&node_seed_path).unwrap());
            let out_request = dir.path().join("req.json");
            std::fs::write(
                &out_request,
                serde_json::to_vec(&SubmitCsrRequest {
                    node_mac: node.derived_mac().0.to_vec(),
                    ed_pubkey: node.ed_pubkey().to_vec(),
                    x_pubkey: node.x_pubkey().to_vec(),
                    enrollment_token: String::new(),
                    key_binding_sig: node.key_binding_sig().to_vec(),
                })
                .unwrap(),
            )
            .unwrap();

            let out_cert_approve = dir.path().join("approve.cert");
            approve(
                &ca_seed_path,
                42,
                &out_request,
                0,
                1000,
                &out_cert_approve,
                admin,
                viewer,
            )
            .unwrap();

            assert_eq!(
                std::fs::read(&out_cert_issue).unwrap(),
                std::fs::read(&out_cert_approve).unwrap(),
                "admin={admin} viewer={viewer}"
            );
        }
    }

    /// `--admin` and `--viewer` together must be rejected, not silently
    /// resolved to one of the two: `conflicts_with` stops this at the CLI
    /// layer, but `issue`/`approve` are also reachable directly (as this test
    /// does), so the same rule has to hold below clap too.
    #[test]
    fn issue_rejects_admin_and_viewer_together() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();
        let node_seed_path = dir.path().join("node.seed");
        write_secret(&node_seed_path, &[2u8; 32]).unwrap();

        let err = issue(
            &ca_seed_path,
            42,
            &None,
            &node_seed_path,
            0,
            1000,
            &dir.path().join("out.cert"),
            true,
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
    }

    /// The same rule holds for `approve`, the CSR-file path into the same
    /// shared `issue_with_flags` helper.
    #[test]
    fn approve_rejects_admin_and_viewer_together() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();

        // A well-formed request, so the admin/viewer clash is what gets blamed
        // rather than the key↔address binding.
        let node = Keypair::from_seed(&[2u8; 32]);
        let request = SubmitCsrRequest {
            node_mac: node.derived_mac().0.to_vec(),
            ed_pubkey: node.ed_pubkey().to_vec(),
            x_pubkey: node.x_pubkey().to_vec(),
            enrollment_token: String::new(),
            key_binding_sig: node.key_binding_sig().to_vec(),
        };
        let req_path = dir.path().join("req.json");
        std::fs::write(&req_path, serde_json::to_vec(&request).unwrap()).unwrap();

        let err = approve(
            &ca_seed_path,
            42,
            &req_path,
            0,
            1000,
            &dir.path().join("out.cert"),
            true,
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
    }

    /// An explicit `--mac` that is not the address `--node-seed` derives is
    /// refused rather than honoured.
    ///
    /// The offline half of design 09 §5: before the key↔address binding this
    /// flag silently minted a certificate for any address an operator typed,
    /// which is the same misissuance `submit_csr` allowed over the wire.
    /// Refused here so the mistake surfaces at the operator's terminal, instead
    /// of as a certificate every node on the mesh rejects.
    #[test]
    fn issue_rejects_a_mac_the_node_seed_does_not_derive() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        let node_seed_path = dir.path().join("node.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();
        write_secret(&node_seed_path, &[2u8; 32]).unwrap();

        let err = issue(
            &ca_seed_path,
            42,
            &Some("02:00:00:00:00:09".to_string()),
            &node_seed_path,
            0,
            1000,
            &dir.path().join("out.cert"),
            false,
            false,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("derives"), "got: {msg}");
        assert!(
            !dir.path().join("out.cert").exists(),
            "nothing may be written for a refused issuance"
        );
    }

    /// Passing the *right* `--mac` still works: the flag survives as a
    /// cross-check on the seed, so a wrong `--node-seed` is caught.
    #[test]
    fn issue_accepts_an_explicit_mac_that_matches_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        let node_seed_path = dir.path().join("node.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();
        write_secret(&node_seed_path, &[2u8; 32]).unwrap();

        let derived = Keypair::from_seed(&[2u8; 32]).derived_mac();
        let spelled = crate::output::format_mac(&derived.0);

        issue(
            &ca_seed_path,
            42,
            &Some(spelled),
            &node_seed_path,
            0,
            1000,
            &dir.path().join("out.cert"),
            false,
            false,
        )
        .unwrap();
        assert!(dir.path().join("out.cert").exists());
    }

    /// `approve` applies the same rule to the CSR it is handed: a request whose
    /// `node_mac` its own `ed_pubkey` does not derive is refused.
    ///
    /// The operator running `approve` is the authorization, so nothing else
    /// checks this file — and a request built by an older client, or edited in
    /// transit on its way through email or a USB stick, is exactly the shape
    /// this catches.
    #[test]
    fn approve_rejects_a_request_whose_mac_its_key_does_not_derive() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();

        let node = Keypair::from_seed(&[2u8; 32]);
        let request = SubmitCsrRequest {
            // A victim's address, under the requester's own keys.
            node_mac: Keypair::from_seed(&[3u8; 32]).derived_mac().0.to_vec(),
            ed_pubkey: node.ed_pubkey().to_vec(),
            x_pubkey: node.x_pubkey().to_vec(),
            enrollment_token: String::new(),
            key_binding_sig: node.key_binding_sig().to_vec(),
        };
        let req_path = dir.path().join("req.json");
        std::fs::write(&req_path, serde_json::to_vec(&request).unwrap()).unwrap();

        let out_cert = dir.path().join("out.cert");
        let err = approve(
            &ca_seed_path,
            42,
            &req_path,
            0,
            1000,
            &out_cert,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("derives"), "got: {err}");
        assert!(!out_cert.exists(), "nothing may be written for a refusal");
    }

    /// `approve` refuses a request file that its named Ed25519 key did not
    /// sign (design 75 §4.4): unsigned, as an older `csr request` wrote it,
    /// or carrying an attacker's X25519 key under the victim's binding. It is
    /// the offline door into the same act as `SubmitCsr`, so it checks too.
    #[test]
    fn approve_refuses_a_request_not_signed_by_the_key_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();
        let victim = Keypair::from_seed(&[2u8; 32]);
        let attacker = Keypair::from_seed(&[9u8; 32]);

        let requests = [
            (victim.x_pubkey(), Vec::new()),
            (attacker.x_pubkey(), victim.key_binding_sig().to_vec()),
            (attacker.x_pubkey(), attacker.key_binding_sig().to_vec()),
        ];
        for (x, sig) in requests {
            let request = SubmitCsrRequest {
                node_mac: victim.derived_mac().0.to_vec(),
                ed_pubkey: victim.ed_pubkey().to_vec(),
                x_pubkey: x.to_vec(),
                enrollment_token: String::new(),
                key_binding_sig: sig,
            };
            let req_path = dir.path().join("req.json");
            std::fs::write(&req_path, serde_json::to_vec(&request).unwrap()).unwrap();
            let out_cert = dir.path().join("out.cert");
            let err = approve(
                &ca_seed_path,
                42,
                &req_path,
                0,
                1000,
                &out_cert,
                false,
                false,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("not signed by the key it names"),
                "got: {err}"
            );
            assert!(!out_cert.exists(), "nothing may be written for a refusal");
        }
    }

    /// A CSR file with a malformed (wrong-length) field is rejected with a
    /// clear error rather than panicking on a failed slice conversion.
    #[test]
    fn approve_rejects_malformed_request() {
        let dir = tempfile::tempdir().unwrap();
        let ca_seed_path = dir.path().join("ca.seed");
        write_secret(&ca_seed_path, &[1u8; 32]).unwrap();

        let bad_request = SubmitCsrRequest {
            node_mac: vec![1, 2, 3],
            ed_pubkey: vec![0u8; 32],
            x_pubkey: vec![0u8; 32],
            enrollment_token: String::new(),
            key_binding_sig: Vec::new(),
        };
        let req_path = dir.path().join("bad.json");
        std::fs::write(&req_path, serde_json::to_vec(&bad_request).unwrap()).unwrap();

        let out_cert = dir.path().join("out.cert");
        let err = approve(
            &ca_seed_path,
            1,
            &req_path,
            0,
            1000,
            &out_cert,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("mac"), "got: {err}");
    }

    /// A 32-byte identity seed is recognised and summarised by its *public*
    /// halves. This is how an operator learns the key clients pin with
    /// `--node-key` on a provider, which derives its own certificate at
    /// startup and so has no certificate file to read it off.
    #[test]
    fn show_describes_an_identity_seed_by_its_public_keys() {
        let seed = [9u8; 32];
        let out = describe(&seed).unwrap();
        let node = Keypair::from_seed(&seed);

        assert!(out.contains("identity seed"), "got: {out}");
        assert!(out.contains(&hex(&node.ed_pubkey())), "got: {out}");
        assert!(out.contains(&hex(&node.x_pubkey())), "got: {out}");
        assert!(
            out.contains(&crate::output::format_mac(&node.derived_mac().0)),
            "the address the key derives is the one a certificate must name; got: {out}"
        );
    }

    /// The seed itself is never printed. `show` is the command an operator
    /// runs to read a file they were told to keep secret, often with someone
    /// watching, so the private half must not reach the terminal.
    #[test]
    fn show_never_prints_the_seed_itself() {
        let seed = [9u8; 32];
        let out = describe(&seed).unwrap();
        assert!(
            !out.contains(&hex(&seed)),
            "the private seed leaked into `cert show` output: {out}"
        );
    }

    /// Length still decides the interpretation: a cert and an anchor keep
    /// being read as themselves now that a third length is recognised.
    #[test]
    fn show_still_distinguishes_a_cert_from_an_anchor() {
        let ca = Authority::from_seed(&[1u8; 32], 0xABCD);
        let node = Keypair::from_seed(&[9u8; 32]);
        let cert = ca.issue_cert(
            node.derived_mac(),
            node.ed_pubkey(),
            node.x_pubkey(),
            0,
            1000,
        );
        assert!(
            describe(cert.as_bytes())
                .unwrap()
                .contains("membership certificate")
        );
        assert!(
            describe(&ca.trust_anchor().to_bytes())
                .unwrap()
                .contains("trust anchor")
        );
    }

    /// Write a valid cert/anchor pair into `dir` and return their paths, so the
    /// tests below can corrupt exactly one half and pin which half is blamed.
    fn valid_pair(dir: &Path) -> (PathBuf, PathBuf) {
        let ca = Authority::from_seed(&[1u8; 32], 0xABCD);
        let node = Keypair::from_seed(&[9u8; 32]);
        let cert = ca.issue_cert(
            node.derived_mac(),
            node.ed_pubkey(),
            node.x_pubkey(),
            0,
            1000,
        );
        let cert_path = dir.join("cert");
        let anchor_path = dir.join("anchor");
        std::fs::write(&cert_path, cert.as_bytes()).unwrap();
        std::fs::write(&anchor_path, ca.trust_anchor().to_bytes()).unwrap();
        (cert_path, anchor_path)
    }

    /// A file that is not a certificate is refused by length rather than
    /// reinterpreted. `auth set` and `csr install` send these bytes to a node,
    /// so a swapped `--cert`/`--trust-anchor` pair must be caught here — before
    /// anything is transmitted — not diagnosed from a remote rejection.
    #[test]
    fn read_credential_rejects_a_wrong_length_cert() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, anchor) = valid_pair(dir.path());
        std::fs::write(&cert, [0u8; 12]).unwrap();

        let err = read_credential(&cert, &anchor).unwrap_err();
        assert!(
            err.to_string().contains("membership certificate"),
            "got: {err}"
        );
    }

    /// The same for a trust anchor, which is the other half of the pair an
    /// install sends and the easier of the two to pass in the wrong slot.
    #[test]
    fn read_credential_rejects_a_wrong_length_trust_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, anchor) = valid_pair(dir.path());
        std::fs::write(&anchor, [0u8; 12]).unwrap();

        let err = read_credential(&cert, &anchor).unwrap_err();
        assert!(err.to_string().contains("trust anchor"), "got: {err}");
    }

    /// The bytes handed back are the files as read, not a re-encoding of the
    /// parsed values — the two must not be able to disagree about what is
    /// actually transmitted.
    #[test]
    fn read_credential_returns_the_bytes_as_read() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, anchor) = valid_pair(dir.path());

        let loaded = read_credential(&cert, &anchor).unwrap();
        assert_eq!(loaded.cert_bytes, std::fs::read(&cert).unwrap());
        assert_eq!(loaded.anchor_bytes, std::fs::read(&anchor).unwrap());
    }

    /// A cross-mesh pair is refused by `read_credential` itself, so neither
    /// install path can transmit one by forgetting to call the check.
    #[test]
    fn read_credential_rejects_a_cross_mesh_pair() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, anchor) = valid_pair(dir.path());
        let theirs = Authority::from_seed(&[2u8; 32], 0xBEEF);
        std::fs::write(&anchor, theirs.trust_anchor().to_bytes()).unwrap();

        let err = read_credential(&cert, &anchor).unwrap_err();
        assert!(err.to_string().contains("mesh_id"), "got: {err}");
    }

    /// A certificate and anchor from *different* meshes are individually
    /// well-formed, so nothing but this cross-check catches them. Installed as
    /// a pair they would leave a node unable to verify its own certificate.
    #[test]
    fn check_mesh_match_rejects_a_cross_mesh_pair() {
        let ours = Authority::from_seed(&[1u8; 32], 0xABCD);
        let theirs = Authority::from_seed(&[2u8; 32], 0xBEEF);
        let node = Keypair::from_seed(&[9u8; 32]);
        let cert = ours.issue_cert(
            node.derived_mac(),
            node.ed_pubkey(),
            node.x_pubkey(),
            0,
            1000,
        );

        let err = check_mesh_match(&cert, &theirs.trust_anchor()).unwrap_err();
        assert!(err.to_string().contains("mesh_id"), "got: {err}");
        check_mesh_match(&cert, &ours.trust_anchor()).expect("a matched pair must pass");
    }

    /// Running `cert init-ca --generate` again must not replace the mesh's root
    /// key: without a backup, every certificate it issued is then orphaned.
    #[test]
    fn init_ca_generate_keeps_an_existing_root_seed() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("root.seed");
        let anchor = dir.path().join("anchor");
        init_ca(1, None, true, Some(seed.clone()), &anchor).unwrap();
        let first = std::fs::read(&seed).unwrap();

        let again = init_ca(1, None, true, Some(seed.clone()), &anchor);
        assert_eq!(
            std::fs::read(&seed).unwrap(),
            first,
            "the root seed was replaced"
        );
        assert!(again.is_err(), "and the operator is told why");
    }

    /// A seed file is its owner's alone.
    #[cfg(unix)]
    #[test]
    fn a_written_seed_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("identity.seed");
        keygen(&Some(seed.clone())).unwrap();
        let mode = std::fs::metadata(&seed).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The same for a node's identity seed.
    #[test]
    fn keygen_keeps_an_existing_identity_seed() {
        let dir = tempfile::tempdir().unwrap();
        let seed = Some(dir.path().join("identity.seed"));
        keygen(&seed).unwrap();
        let first = std::fs::read(seed.as_ref().unwrap()).unwrap();

        let again = keygen(&seed);
        assert_eq!(
            std::fs::read(seed.as_ref().unwrap()).unwrap(),
            first,
            "the identity seed was replaced"
        );
        assert!(again.is_err(), "and the operator is told why");
    }
}
