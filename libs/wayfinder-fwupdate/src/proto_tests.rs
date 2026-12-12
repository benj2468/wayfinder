use wayfinder_protos::wayfinder::v1alpha as wire;

use crate::FirmwareManifest;
use crate::manifest::MAX_COMMIT_LEN;
use crate::manifest::MAX_VERSION_LEN;
use crate::proto::WireManifestError;
use crate::tests::manifest_for;
use crate::tests::signer;

fn wire_manifest() -> wire::FirmwareManifest {
    manifest_for(b"an image").to_proto()
}

#[test]
fn a_manifest_survives_the_wire_and_still_verifies() {
    let m = manifest_for(b"an image");
    let back = FirmwareManifest::from_proto(&m.to_proto()).unwrap();
    assert_eq!(back, m);
    assert!(back.verify(&signer().ed_pubkey()));
}

#[test]
fn the_wire_carries_every_field_as_the_proto_names_it() {
    let m = manifest_for(b"an image");
    let w = m.to_proto();
    assert_eq!(w.format, u32::from(m.format));
    assert_eq!(w.board, m.board.get());
    assert_eq!(w.image_len, m.image_len);
    assert_eq!(w.image_sha512, m.image_sha512);
    assert_eq!(w.security_version, m.security_version);
    assert_eq!(w.signature, m.signature);
    let build = w.build.unwrap();
    assert_eq!(build.version, m.build.version.as_str());
    assert_eq!(build.commit, m.build.commit.as_str());
    assert_eq!(build.dirty, m.build.dirty);
}

#[test]
fn refuses_a_format_wider_than_a_byte() {
    let mut w = wire_manifest();
    w.format = 0x101;
    assert_eq!(
        FirmwareManifest::from_proto(&w),
        Err(WireManifestError::Format(0x101))
    );
}

#[test]
fn refuses_a_manifest_with_no_build() {
    let mut w = wire_manifest();
    w.build = None;
    assert_eq!(
        FirmwareManifest::from_proto(&w),
        Err(WireManifestError::MissingBuild)
    );
}

#[test]
fn refuses_a_digest_or_signature_of_the_wrong_length() {
    for len in [0, 63, 65] {
        let mut w = wire_manifest();
        w.image_sha512 = vec![0; len];
        assert_eq!(
            FirmwareManifest::from_proto(&w),
            Err(WireManifestError::Digest(len))
        );
        let mut w = wire_manifest();
        w.signature = vec![0; len];
        assert_eq!(
            FirmwareManifest::from_proto(&w),
            Err(WireManifestError::Signature(len))
        );
    }
}

#[test]
fn refuses_build_strings_past_their_signed_bounds() {
    let mut w = wire_manifest();
    w.build.as_mut().unwrap().version = "v".repeat(MAX_VERSION_LEN + 1);
    assert_eq!(
        FirmwareManifest::from_proto(&w),
        Err(WireManifestError::VersionTooLong(MAX_VERSION_LEN + 1))
    );
    let mut w = wire_manifest();
    w.build.as_mut().unwrap().commit = "c".repeat(MAX_COMMIT_LEN + 1);
    assert_eq!(
        FirmwareManifest::from_proto(&w),
        Err(WireManifestError::CommitTooLong(MAX_COMMIT_LEN + 1))
    );
}

#[test]
fn accepts_build_strings_exactly_at_their_bounds() {
    let mut w = wire_manifest();
    w.build.as_mut().unwrap().version = "v".repeat(MAX_VERSION_LEN);
    w.build.as_mut().unwrap().commit = "c".repeat(MAX_COMMIT_LEN);
    let m = FirmwareManifest::from_proto(&w).unwrap();
    assert_eq!(m.build.version.len(), MAX_VERSION_LEN);
    assert_eq!(m.build.commit.len(), MAX_COMMIT_LEN);
}
