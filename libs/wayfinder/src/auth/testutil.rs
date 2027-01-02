//! Fixtures shared by this module's test submodules.
//!
//! Here rather than in any one of them because every topic needs a mesh:
//! an authority, a member holding a certificate it signed, and a pair of
//! nodes that have admitted each other. Duplicating that per file is how
//! two files end up disagreeing about what a valid member looks like.

use super::*;
use batman::wire::BATMAN_VERSION;
use batman::wire::BatmanKeepAlivePacket;
use batman::wire::BatmanOgmPacket;
use batman::wire::BatmanPacketType;
use wayfinder_auth::Authority;

/// The address the identity seeded with `n` derives.
///
/// Not the compact `00:00:00:00:00:n` this used to be: since the key↔address
/// binding landed (design 09 §5) a certificate's subject *is* the address
/// its key derives, so a fixture that numbered addresses independently of
/// the keys it mints could not produce a certificate that verifies. The
/// module's `member`/`verified_cert` helpers already paired seed `n` with
/// `mac(n)` almost everywhere, so pairing them here fixes the whole module
/// at once — and makes the mismatch impossible to write by accident.
pub(crate) fn mac(n: u8) -> Mac {
    Keypair::from_seed(&[n; 32]).derived_mac()
}

/// Build a bare OGM (header only, no TVLV) for `orig` into a fresh buffer,
/// returning `(buf, len)` with generous trailing capacity for augmentation.
pub(crate) fn bare_ogm(orig: Mac, seqno: u32) -> ([u8; 512], usize) {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: seqno.to_be(),
        orig,
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    let mut buf = [0u8; 512];
    buf[..OGM_HDR].copy_from_slice(ogm.as_bytes());
    (buf, OGM_HDR)
}

/// `auth` hears the neighbour `mac(n)` on `iface_idx`, whose OGM says it holds no
/// revocation. So it lacks every one `auth` holds or learns, until its next OGM.
pub(in crate::auth) fn hears_neighbor_without_revocations(
    auth: &mut OgmAuth,
    n: u8,
    iface_idx: usize,
) {
    let (ogm, len) = bare_ogm(mac(n), 1);
    auth.note_neighbor_hash(mac(n), iface_idx, Duration::from_secs(20), &ogm[..len]);
}

/// Build a bare keep-alive body (header only, no auth trailer) into a fresh
/// buffer, returning `(buf, len)` with generous trailing capacity for
/// augmentation.
pub(in crate::auth) fn bare_keepalive() -> ([u8; 128], usize) {
    let pkt = BatmanKeepAlivePacket {
        packet_type: BatmanPacketType::Keepalive.as_u8(),
        version: BATMAN_VERSION,
    };
    let mut buf = [0u8; 128];
    let len = core::mem::size_of::<BatmanKeepAlivePacket>();
    buf[..len].copy_from_slice(pkt.as_bytes());
    (buf, len)
}

/// An authority and a member node's auth state, sharing the same anchor, with
/// a nonce session drawn from `seed` as a booted node's shell would install.
pub(crate) fn member(authority: &Authority, seed: u8, m: Mac, valid_to: u64) -> OgmAuth {
    let mut auth = unseeded_member(authority, seed, m, valid_to);
    with_session(&mut auth, seed);
    auth
}

/// [`member`] without a nonce session: what `CentralRouter::set_auth` is
/// handed, and what a node whose shell never seeds is left with.
pub(crate) fn unseeded_member(authority: &Authority, seed: u8, m: Mac, valid_to: u64) -> OgmAuth {
    let kp = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), 0, valid_to);
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    auth
}

/// A member like [`member`], but whose certificate carries `x_pubkey` in place
/// of the key its seed derives — a certificate the root really signed, which
/// is how a low-order X25519 key (issue #103) would reach a node.
pub(in crate::auth) fn member_with_x_pubkey(
    authority: &Authority,
    seed: u8,
    m: Mac,
    valid_to: u64,
    x_pubkey: [u8; 32],
) -> OgmAuth {
    let kp = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(m, kp.ed_pubkey(), x_pubkey, 0, valid_to);
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    auth
}

/// Every alarm `f` raises, read off a fresh board installed for its duration.
///
/// A fresh board per call, so one test's raises never leak into another's
/// count while the suite runs its tests in parallel.
pub(in crate::auth) fn alarms_raised_by(f: impl FnOnce()) -> Vec<wayfinder_alarm::Alarm> {
    let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
    wayfinder_alarm::with_board(&board, f);
    board.snapshot().alarms
}

/// Asserts that `alarms` is exactly one `MisissuedCertificate` row, a warning
/// about `subject` folding `count` raises.
pub(in crate::auth) fn assert_one_misissued_certificate_alarm(
    alarms: &[wayfinder_alarm::Alarm],
    subject: Mac,
    count: u32,
) {
    assert_eq!(alarms.len(), 1, "one row for the refusal: {alarms:?}");
    let raised = &alarms[0];
    assert_eq!(
        raised.kind,
        wayfinder_alarm::AlarmKind::MisissuedCertificate
    );
    assert_eq!(raised.severity, wayfinder_alarm::Severity::Warning);
    assert_eq!(
        raised.subject,
        wayfinder_alarm::Subject::Node(wayfinder_alarm::NodeId::new(&subject.0)),
        "attributed to the address the certificate names"
    );
    assert_eq!(raised.count, count, "the count carries the volume");
}

/// A neighbour entry for the identity seeded `seed`, but *addressed* at
/// `at` — the `derive_mac` collision the §8.9 identity lock now exists for.
///
/// Since the key↔address binding landed (design 09 §5) a certificate cannot
/// name an address its key does not derive, so a second *certified* key for
/// one address is refused by `verify_cert` before `cache_neighbor` ever sees
/// it. The lock survives as defense in depth over exactly one residual: two
/// distinct identity keys hashing to one 46-bit address. That cannot be
/// minted (it would need a preimage), so it is built here by hand — a
/// genuine verified certificate with its subject rewritten, which is the
/// same state a real collision would produce.
pub(in crate::auth) fn colliding_neighbor(
    authority: &Authority,
    seed: u8,
    at: Mac,
    valid_to: u64,
    holder: &OgmAuth,
) -> NeighborKeys {
    let kp = Keypair::from_seed(&[seed; 32]);
    let raw = authority.issue_cert(kp.derived_mac(), kp.ed_pubkey(), kp.x_pubkey(), 0, valid_to);
    let mut cert = authority
        .trust_anchor()
        .verify_cert(&raw, Clocked::At(100))
        .expect("the colliding key's own certificate is perfectly valid");
    // The collision itself: the same key, reached at another address.
    cert.mac = at;
    NeighborKeys {
        pairwise_key: holder
            .keypair
            .pairwise_key(&cert.x_pubkey)
            .expect("a seeded test key is contributory"),
        cert,
        raw_cert: raw,
        last_ogm: None,
        held_until: 0,
        cert_heard: 0,
        direct_until: 0,
    }
}

/// A [`VerifiedCert`] for `m` issued at `issued_at`, for the tests that
/// exercise [`OgmAuth::is_revoked`] directly rather than driving it
/// through [`OgmAuth::verify_ogm`].
pub(in crate::auth) fn verified_cert(
    authority: &Authority,
    seed: u8,
    m: Mac,
    issued_at: u64,
) -> VerifiedCert {
    let kp = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), issued_at, 1_000_000);
    authority
        .trust_anchor()
        .verify_cert(&cert, Clocked::At(issued_at))
        .expect("a freshly issued cert verifies at its own issuance instant")
}

/// [`member`] with an explicit issuance instant and clock, for the
/// revocation-by-invalidity-date tests: which side of a revocation's
/// instant a certificate was issued on is the whole question there, and
/// [`member`]'s hardcoded `not_before` of 0 cannot express it.
pub(in crate::auth) fn member_issued_at(
    authority: &Authority,
    seed: u8,
    m: Mac,
    issued_at: u64,
    valid_to: u64,
    wall: Clocked,
) -> OgmAuth {
    let kp = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), issued_at, valid_to);
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(wall.unix_or_zero()), wall);
    auth
}

/// Exchange one signed OGM each way, so both nodes hold the other's
/// verified certificate and the pairwise key derived from it — the
/// precondition for any pairwise operation between them.
pub(crate) fn admit_each_other(x: &mut OgmAuth, x_mac: Mac, y: &mut OgmAuth, y_mac: Mac) {
    let (mut buf, len) = bare_ogm(x_mac, 7);
    let len = x.augment_ogm(0, &mut buf, len).expect("augment");
    assert_eq!(y.verify_ogm(&buf[..len]), OgmVerdict::Verified);

    let (mut buf, len) = bare_ogm(y_mac, 7);
    let len = y.augment_ogm(0, &mut buf, len).expect("augment");
    assert_eq!(x.verify_ogm(&buf[..len]), OgmVerdict::Verified);
}

/// The `default` profile's capacities, spelled out positionally.
pub(in crate::auth) type DefaultAuth =
    OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>;

/// Exchange OGMs both ways so `a` and `b` each cache the other's verified
/// pairwise key (a precondition for tagging/verifying directed frames).
pub(in crate::auth) fn mutual_verify(a: &mut OgmAuth, a_mac: Mac, b: &mut OgmAuth, b_mac: Mac) {
    let (mut buf, len) = bare_ogm(a_mac, 1);
    let len = a.augment_ogm(0, &mut buf, len).unwrap();
    assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
    let (mut buf, len) = bare_ogm(b_mac, 1);
    let len = b.augment_ogm(0, &mut buf, len).unwrap();
    assert_eq!(a.verify_ogm(&buf[..len]), OgmVerdict::Verified);
}

/// Install a nonce session drawn from `byte` into `auth`, as a shell's
/// `CentralRouter::seed_session` would at boot (design 51 §4.3).
pub(crate) fn with_session(auth: &mut OgmAuth, byte: u8) {
    auth.install_session(NonceSession::new(
        wayfinder_auth::SessionEntropy::from_random_bytes([byte; 32]),
    ));
}

/// Rewrite the `Cert` record of an OGM built by
/// [`augment_ogm`](OgmAuth::augment_ogm) into that certificate's `CertFp`, in
/// place, keeping every other record. Returns the new length.
///
/// This is what a node of an older release sends with lazy certificate
/// distribution on, and what `augment_ogm` itself sends over BLE while a
/// revocation takes the certificate's room. The signature covers the full
/// certificate whichever record carries it, so the result still verifies
/// against a cache that holds it.
pub(crate) fn to_fingerprint_ogm(buf: &mut [u8], len: usize) -> usize {
    let mut out = buf[..OGM_HDR].to_vec();
    let mut off = OGM_HDR;
    while off < len {
        let value_len = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
        let record = &buf[off..off + TVLV_HDR + value_len];
        if record[0] == TvlvType::Cert.as_u8() {
            let fp = MembershipCert::from_bytes(&record[TVLV_HDR..])
                .expect("a well-formed certificate")
                .fingerprint();
            out.extend_from_slice(&[TvlvType::CertFp.as_u8(), record[1]]);
            out.extend_from_slice(&u16::try_from(fp.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&fp);
        } else {
            out.extend_from_slice(record);
        }
        off += TVLV_HDR + value_len;
    }
    assert!(out.len() < len, "the OGM carried a certificate");
    let tvlv_len = u16::try_from(out.len() - OGM_HDR).unwrap();
    out[TVLV_LEN_OFF..TVLV_LEN_OFF + 2].copy_from_slice(&tvlv_len.to_be_bytes());
    buf[..out.len()].copy_from_slice(&out);
    out.len()
}
