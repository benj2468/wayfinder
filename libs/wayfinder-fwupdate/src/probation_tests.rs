//! Tests for [`ProbationLatch`](crate::probation::ProbationLatch).

use crate::probation::FatalAction;
use crate::probation::ProbationLatch;

#[test]
fn a_confirmed_image_halts_on_a_fatal_error() {
    let latch = ProbationLatch::new();
    assert_eq!(latch.on_fatal(), FatalAction::Halt);
}

#[test]
fn an_image_on_probation_resets_on_a_fatal_error_so_the_bootloader_reverts_it() {
    let latch = ProbationLatch::new();
    latch.enter();
    assert_eq!(latch.on_fatal(), FatalAction::Reset);
}

#[test]
fn a_confirmed_probation_halts_again() {
    let latch = ProbationLatch::new();
    latch.enter();
    latch.confirmed();
    assert_eq!(latch.on_fatal(), FatalAction::Halt);
}

#[test]
fn the_latch_works_from_a_static_the_way_a_panic_handler_reads_it() {
    static LATCH: ProbationLatch = ProbationLatch::new();
    assert_eq!(LATCH.on_fatal(), FatalAction::Halt);
    LATCH.enter();
    assert_eq!(LATCH.on_fatal(), FatalAction::Reset);
    LATCH.confirmed();
    assert_eq!(LATCH.on_fatal(), FatalAction::Halt);
}
