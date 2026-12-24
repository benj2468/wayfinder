//! The dashboard's shared connection to its node.

#![cfg(feature = "mock-node")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::future::Future;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use beans_rs::known_bug;

/// A browser that disconnects drops the request's future wherever it stands,
/// here after the request went out and before the reply was read. The next
/// request must not be handed that reply.
#[known_bug("wf-8vp9", expected = "the next request got the abandoned one's reply")]
#[tokio::test]
async fn an_abandoned_request_does_not_answer_the_next_one() {
    let conn = common::serve_mock_node().await;
    conn.run(async |client| client.node_info().await)
        .await
        .expect("connected");

    // One poll sends the request; leaving the block drops it unanswered.
    {
        let mut abandoned = pin!(conn.run(async |client| client.node_info().await));
        let pending = poll_fn(|cx| Poll::Ready(abandoned.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "no reply can have arrived within one poll");
    }

    conn.run(async |client| client.routing_table().await)
        .await
        .expect("the next request got the abandoned one's reply");
}
