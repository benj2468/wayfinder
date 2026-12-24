//! Every shape of failing test the marker must accept. Each of these fails in
//! its body, so this suite passes only because of the marker.
//!
//! The bean IDs are made up: `scripts/bean-tests.py` does not scan this crate.

use wayfinder_known_bug::known_bug;

#[known_bug("wf-0000")]
#[test]
fn a_panic() {
    assert_eq!(1 + 1, 3);
}

#[known_bug("wf-0000", expected = "the frame was lost")]
#[test]
fn a_panic_with_the_expected_message() {
    panic!("the frame was lost on hop 2");
}

#[known_bug("wf-0000", expected = "invalid digit")]
#[test]
fn an_error_result() -> Result<(), std::num::ParseIntError> {
    "x".parse::<u8>()?;
    Ok(())
}

#[known_bug("wf-0000", expected = "elapsed")]
#[tokio::test]
async fn an_async_error_result() -> Result<(), Box<dyn std::error::Error>> {
    let wait = std::time::Duration::from_millis(1);
    tokio::time::timeout(wait, std::future::pending::<()>()).await?;
    Ok(())
}

#[known_bug("wf-0000")]
#[tokio::test]
async fn an_async_panic() {
    tokio::task::yield_now().await;
    panic!("lost");
}
