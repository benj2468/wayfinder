use wayfinder_protos::wayfinder::v1alpha as wire;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request as RequestKind;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response as ResponseKind;

use crate::FirmwareManifest;
use crate::RunningState;
use crate::Updater;
use crate::manifest::MAX_COMMIT_LEN;
use crate::manifest::MAX_VERSION_LEN;
use crate::proto::FirmwareService;
use crate::proto::ManagedUpdater;
use crate::proto::WireManifestError;
use crate::tests::MemSlot;
use crate::tests::OTHER_BOARD;
use crate::tests::RUNNING;
use crate::tests::image;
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

// --- the management arm ------------------------------------------------------

fn never_restarts() -> ! {
    panic!("a test asked the node to reset")
}

fn running_build() -> wire::BuildInfo {
    wire::BuildInfo {
        version: "v0.4.0".into(),
        commit: "35dcaee".into(),
        dirty: false,
        source: wire::BuildSource::Git as i32,
    }
}

fn managed() -> ManagedUpdater<MemSlot> {
    ManagedUpdater::new(
        Updater::new(MemSlot::new(), signer().ed_pubkey(), RUNNING),
        running_build(),
        wire::FirmwareAttemptOutcome::Unspecified,
        never_restarts,
    )
}

fn begin(m: &FirmwareManifest) -> RequestKind {
    RequestKind::BeginFirmwareUpdate(wire::BeginFirmwareUpdateRequest {
        manifest: Some(Box::new(m.to_proto())),
    })
}

fn write(offset: usize, data: &[u8]) -> RequestKind {
    RequestKind::WriteFirmwareChunk(wire::WriteFirmwareChunkRequest {
        offset: offset as u32,
        data: data.to_vec(),
    })
}

fn finish() -> RequestKind {
    RequestKind::FinishFirmwareUpdate(wire::FinishFirmwareUpdateRequest {})
}

fn status(fw: &mut ManagedUpdater<MemSlot>) -> wire::GetFirmwareStatusResponse {
    match fw
        .handle(&RequestKind::GetFirmwareStatus(
            wire::GetFirmwareStatusRequest {},
        ))
        .response
    {
        Some(ResponseKind::FirmwareStatus(s)) => s,
        other => panic!("expected FirmwareStatus, got {other:?}"),
    }
}

fn is_error(response: &wire::WayfinderResponse) -> bool {
    matches!(response.response, Some(ResponseKind::Error(_)))
}

#[test]
fn begin_answers_how_much_is_staged() {
    let img = image(300);
    let mut fw = managed();
    assert_eq!(
        fw.handle(&begin(&manifest_for(&img))).response,
        Some(ResponseKind::BeginFirmwareUpdate(
            wire::BeginFirmwareUpdateResponse { staged_len: 0 }
        ))
    );
    fw.handle(&write(0, &img[..100]));
    assert_eq!(
        fw.handle(&begin(&manifest_for(&img))).response,
        Some(ResponseKind::BeginFirmwareUpdate(
            wire::BeginFirmwareUpdateResponse { staged_len: 100 }
        )),
        "the same manifest again resumes"
    );
}

#[test]
fn a_whole_push_arms_and_only_then_asks_for_a_restart() {
    let img = image(300);
    let mut fw = managed();
    fw.handle(&begin(&manifest_for(&img)));
    for (i, chunk) in img.chunks(128).enumerate() {
        assert_eq!(
            fw.handle(&write(i * 128, chunk)).response,
            Some(ResponseKind::WriteFirmwareChunk(
                wire::WriteFirmwareChunkResponse {
                    staged_len: (i * 128 + chunk.len()) as u32
                }
            ))
        );
    }
    assert!(!fw.restart_requested(), "staged is not armed");
    assert_eq!(
        fw.handle(&finish()).response,
        Some(ResponseKind::Empty(wire::Empty {}))
    );
    assert!(fw.restart_requested());
    assert!(status(&mut fw).armed);
}

#[test]
fn a_refused_request_is_an_error_and_status_says_why() {
    let img = image(300);
    let mut foreign = manifest_for(&img);
    foreign.board = OTHER_BOARD;
    foreign.sign(&signer());
    let mut fw = managed();
    assert!(is_error(&fw.handle(&begin(&foreign))));
    let s = status(&mut fw);
    assert_eq!(
        s.last_attempt,
        wire::FirmwareAttemptOutcome::Rejected as i32
    );
    assert!(!s.last_rejection.is_empty());
    assert!(!fw.restart_requested());
}

#[test]
fn an_out_of_order_chunk_is_refused_and_recorded() {
    let img = image(300);
    let mut fw = managed();
    fw.handle(&begin(&manifest_for(&img)));
    assert!(is_error(&fw.handle(&write(100, &img[100..200]))));
    assert_eq!(
        status(&mut fw).last_attempt,
        wire::FirmwareAttemptOutcome::Rejected as i32
    );
}

#[test]
fn a_begin_without_a_usable_manifest_is_refused() {
    let mut fw = managed();
    let none =
        RequestKind::BeginFirmwareUpdate(wire::BeginFirmwareUpdateRequest { manifest: None });
    assert!(is_error(&fw.handle(&none)));
    let mut short = manifest_for(&image(10)).to_proto();
    short.signature.truncate(10);
    let short = RequestKind::BeginFirmwareUpdate(wire::BeginFirmwareUpdateRequest {
        manifest: Some(Box::new(short)),
    });
    assert!(is_error(&fw.handle(&short)));
    assert!(status(&mut fw).staged.is_none());
}

#[test]
fn a_successful_begin_clears_the_last_rejection() {
    let img = image(300);
    let mut fw = managed();
    fw.handle(&finish());
    assert!(!status(&mut fw).last_rejection.is_empty());
    fw.handle(&begin(&manifest_for(&img)));
    let s = status(&mut fw);
    assert!(s.last_rejection.is_empty());
    assert_eq!(
        s.last_attempt,
        wire::FirmwareAttemptOutcome::Unspecified as i32
    );
}

#[test]
fn status_reports_the_running_build_and_the_session() {
    let img = image(300);
    let m = manifest_for(&img);
    let mut fw = managed();
    fw.updater_mut().slot_mut().state = RunningState::Probation;
    let s = status(&mut fw);
    assert_eq!(s.running, Some(running_build()));
    // A freshly swapped image is on probation, and reports confirmed once the
    // board's probation logic confirms it.
    assert_eq!(s.image_state, wire::FirmwareImageState::Probation as i32);
    fw.updater_mut().confirm().unwrap();
    assert_eq!(
        status(&mut fw).image_state,
        wire::FirmwareImageState::Confirmed as i32
    );
    assert!(s.staged.is_none());
    assert_eq!((s.staged_len, s.armed), (0, false));

    fw.handle(&begin(&m));
    fw.handle(&write(0, &img[..128]));
    let s = status(&mut fw);
    assert_eq!(s.staged, Some(m.to_proto()));
    assert_eq!((s.staged_len, s.armed), (128, false));
}

#[test]
fn status_carries_what_the_board_learned_at_boot() {
    let mut fw = ManagedUpdater::new(
        Updater::new(MemSlot::new(), signer().ed_pubkey(), RUNNING),
        running_build(),
        wire::FirmwareAttemptOutcome::Reverted,
        never_restarts,
    );
    assert_eq!(
        status(&mut fw).last_attempt,
        wire::FirmwareAttemptOutcome::Reverted as i32
    );
}

#[test]
fn a_router_request_is_answered_with_an_error_not_a_panic() {
    let mut fw = managed();
    let alarms = RequestKind::GetAlarms(wire::GetAlarmsRequest::default());
    assert!(is_error(&fw.handle(&alarms)));
}
