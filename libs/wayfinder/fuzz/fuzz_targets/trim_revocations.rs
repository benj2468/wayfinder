//! Fuzz [`trim_revocations`], which rewrites an OGM that came off the air before
//! this node relays it onto a link too small for it (design 45 §3.3). It checks
//! what a receiver needs of the result, not only that nothing panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wayfinder::auth::trim_revocations;
use wayfinder::batman::wire::BatmanOgmPacket;
use wayfinder::batman::wire::BatmanTvlvHdr;
use wayfinder::batman::wire::TvlvType;

const OGM_HDR: usize = size_of::<BatmanOgmPacket>();
const TVLV_HDR: usize = size_of::<BatmanTvlvHdr>();
/// Where `tvlv_len` is, the last field of the header.
const TVLV_LEN: usize = OGM_HDR - 2;

/// The records of `ogm`, header included, or `None` if they do not add up to
/// its `tvlv_len` and to its end.
fn records(ogm: &[u8]) -> Option<Vec<&[u8]>> {
    let mut tail = ogm.get(OGM_HDR..)?;
    if usize::from(u16::from_be_bytes([ogm[TVLV_LEN], ogm[TVLV_LEN + 1]])) != tail.len() {
        return None;
    }
    let mut found = Vec::new();
    while !tail.is_empty() {
        let len = usize::from(u16::from_be_bytes([*tail.get(2)?, *tail.get(3)?]));
        let (record, rest) = tail.split_at_checked(TVLV_HDR + len)?;
        found.push(record);
        tail = rest;
    }
    Some(found)
}

fuzz_target!(|input: (u16, bool, Vec<u8>)| {
    let (limit, fix_len, mut ogm) = input;
    let limit = usize::from(limit);
    // Half the inputs get the length that matches them. Otherwise the fuzzer
    // spends its time guessing it, and rarely gets past the first check.
    if fix_len
        && let Some(tail) = ogm.len().checked_sub(OGM_HDR)
        && let Ok(tail) = u16::try_from(tail)
    {
        ogm[TVLV_LEN..OGM_HDR].copy_from_slice(&tail.to_be_bytes());
    }
    let before = ogm.clone();
    let len = trim_revocations(&mut ogm, before.len(), limit);
    if len == before.len() {
        assert_eq!(ogm, before, "untouched");
        if len > limit
            && let Some(records) = records(&before)
        {
            assert!(!records.iter().any(|r| is_revocation(r)), "nothing to cut");
        }
        return;
    }
    assert!(len < before.len());
    let was = records(&before).expect("only an OGM that adds up is cut");
    let now = records(&ogm[..len]).expect("and it still does");
    assert_eq!(ogm[..TVLV_LEN], before[..TVLV_LEN]);

    let split = |records: Vec<&'_ [u8]>| -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        records
            .into_iter()
            .map(<[u8]>::to_vec)
            .partition(|r| is_revocation(r))
    };
    let (was_revoked, was_other) = split(was);
    let (now_revoked, now_other) = split(now);
    assert_eq!(now_other, was_other);
    assert_eq!(
        now_revoked,
        was_revoked[..now_revoked.len()],
        "the first ones"
    );
    assert!(len <= limit || now_revoked.is_empty());
    let next = was_revoked[now_revoked.len()].len();
    assert!(len + next > limit, "cut no more than it had to");
});

fn is_revocation(record: &[u8]) -> bool {
    record[0] == TvlvType::Revoke.as_u8()
}
