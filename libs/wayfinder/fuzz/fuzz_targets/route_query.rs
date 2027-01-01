//! Fuzz [`route_vouch::parse`], which reads design 73 §4's `RouteQuestion`
//! and `RouteVouch` once their pairwise trailer has been checked and removed.
//! A member holding a pairwise key chooses every byte.
//!
//! What must hold: a frame that parses is exactly the 12 bytes
//! [`route_vouch::build`] writes for what it parsed to, so nothing is read in
//! part and nothing is ignored.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wayfinder::auth::route_vouch;
use wayfinder::batman::wire::BatmanPacketType;
use wayfinder::interfaces::frame::Mac;

fuzz_target!(|data: &[u8]| {
    let from = Mac([2, 0, 0, 0, 0, 3]);
    let Some(query) = route_vouch::parse(from, data) else {
        return;
    };
    assert_eq!(query.neighbor, from);
    let kind = BatmanPacketType::from_u8(data[0]).unwrap_or(BatmanPacketType::RouteQuestion);
    let mut buf = [0u8; 12];
    let frame = route_vouch::build(kind, from, &query, &mut buf).expect("12 bytes fit");
    assert_eq!(&frame.payload[1..], &data[1..], "parsed {query:?}");
});
