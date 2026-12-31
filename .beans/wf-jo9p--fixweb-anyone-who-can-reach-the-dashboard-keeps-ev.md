---
# wf-jo9p
title: 'fix(web): an anonymous flood of a few logins a second keeps every account from signing in to the dashboard'
status: todo
type: bug
priority: critical
tags:
    - type::security
    - found-by::pentest
    - area::web
created_at: 2026-12-31T11:56:16Z
updated_at: 2026-12-31T15:00:00Z
---


**Attacker:** an outsider with no account, no certificate and no cookie, who can reach the web dashboard's sign-in endpoint (`POST /api/login`). Nothing else: no user name, no password, no token. Any user name works, so the per-account lockout never engages. The deployed dashboard is in login mode and published on the internet through the Cloudflare Tunnel (`nix/machines/wayfinder-ca/common.nix:118-145`), which is why this bean is `critical` under the penetration-tester's rule that a finding is critical when its PoC would work against a surface the deployed dashboard exposes. On its own merits it is a bounded denial of service (`normal`). The PoC was not run against the deployed dashboard; see Limits.

**Impact:** while the attacker sends about eight wrong logins a second, nobody signs in through the dashboard: in 8 runs of the PoC below the admin's right password was refused 160 times out of 160. A slower flood still shuts out most sign-ins: at 1.25 a second (an earlier version of the PoC), the admin got in on 2 tries of 32 over four runs in review. Administrators and viewers alike are refused with the right password, by two different limits depending on the flood's rate (two rates, two buckets). At 1.25 a second it is the provider's per-source *login* bucket: "too many login attempts from this source; wait before retrying". At about eight a second the login bucket refuses only the first two or three seconds; after that the provider's per-source *connection* bucket is empty too, and it resets the dashboard's TLS connection before `AuthenticateUser` is read ("connecting to the provider at 127.0.0.1:…: TLS handshake with the management API: Connection reset by peer"). In the run below and in all five of the principal's runs in review, it switched to the reset within the first three seconds and stayed there. (The earlier 8 runs counted refusals only, not which limit refused.) The attack runs for as long as the attacker wants, at a cost of about eight small HTTP POSTs a second. The operator's way back is the provider host's own seed (`wayfinderctl` at the self-key tier), or a `.wfauth` file if they kept one.

The reason: the dashboard makes every sign-in on the browser's behalf from its own process, over a fresh anonymous connection to the provider (`bins/wayfinder-web/src/session.rs:393-404`). The provider rate-limits `AuthenticateUser` per *source IP* (`libs/wayfinder-server/src/transport.rs:1293-1296`, bucket of 5, refill 1/s at `:204,219`). So every visitor to the dashboard spends one bucket, the dashboard's address (on the deployed CA, `127.0.0.1`, `common.nix:190`). The dashboard has no limit of its own before it spends that bucket (`bins/wayfinder-web/src/api.rs:96-130` checks nothing about the caller), and it cannot tell visitors apart when it spends it. The doc comment at `transport.rs:193-203` says this sharing is the case it was sized for: the whole dashboard's sign-in wave. What it does not cover is that one visitor can spend the whole wave. The same holds one layer down: every dashboard sign-in is also a fresh connection, and the provider rate-limits new connections per source IP too (`transport.rs:513-516`, bucket of 20, refill 2/s at `:258,264`), so a flood faster than two a second empties that bucket as well, and the dashboard cannot reach the provider at all for a sign-in.

**Proof of concept:** run against `2257e3d`, against the dashboard's real router in login mode over the mock login node. That node is the real `wayfinder-server` TLS listener (`serve_tls_server_with_vpn`, `bins/wayfinder-web/src/mock.rs:1111-1116`) with its default limits, and is its own CA, as the deployed one is. Save as `bins/wayfinder-web/tests/pentest_poc_scratch.rs`, then run `cargo nextest run -p wayfinder-web --features mock-node --test pentest_poc_scratch --no-capture`:

```rust
//! SCRATCH PoC — not committed.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use tower::ServiceExt;
use wayfinder_web::mock::{MOCK_ADMIN_USER, MOCK_PASSWORD};

async fn login(app: &axum::Router, user: &str, pw: &str) -> (u16, String) {
    let req = Request::post("/api/login")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(Body::from(format!("username={user}&password={pw}&totp_code=")))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn poc_anonymous_login_flood_shuts_everyone_out_of_the_dashboard() {
    let app = common::login_router().await;
    // Attacker: no cookie, no account. Random user names, so no account is
    // locked and nothing per-account stops them.
    for i in 0..6 {
        let (s, b) = login(&app, &format!("nobody{i}"), "x").await;
        println!("attacker #{i}: {s} {b}");
    }
    // The admin, with the right password, immediately after.
    let (s, b) = login(&app, MOCK_ADMIN_USER, MOCK_PASSWORD).await;
    println!("admin, right password, after the burst: {s} {b}");
    // Attacker keeps going from its own task, one request every 100 ms
    // (at most 10/s; one request at a time), for 20 s. The admin tries once
    // a second.
    let flood = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut sent = 0u32;
            let t0 = std::time::Instant::now();
            while t0.elapsed() < std::time::Duration::from_secs(21) {
                let _ = login(&app, &format!("flood{sent}"), "x").await;
                sent += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            (sent, t0.elapsed())
        })
    };
    let mut admin_ok = 0;
    let mut admin_refused = 0;
    for n in 1..=20u32 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let (s, b) = login(&app, MOCK_ADMIN_USER, MOCK_PASSWORD).await;
        if b.contains("LoggedIn") { admin_ok += 1 } else { admin_refused += 1 }
        println!("t={:>2}s admin: {s} {}", n, &b[..b.len().min(120)]);
    }
    let (sent, took) = flood.await.unwrap();
    println!("attacker sent {sent} in {:.1} s ({:.1}/s)", took.as_secs_f64(), sent as f64 / took.as_secs_f64());
    println!("admin sign-ins during the flood: {admin_ok} accepted, {admin_refused} refused");
}
```

Output of one run (re-run on this branch at `2257e3d`'s code; each admin line is cut at 120 characters by the PoC):

```
attacker #0: 200 "Denied"
...
attacker #4: 200 "Denied"
attacker #5: 500 ServerError|asking the provider to authenticate this login: server error: too many login attempts from this source; wait before retrying
admin, right password, after the burst: 500 ServerError|asking the provider to authenticate this login: server error: too many login attempts from this source; wait before retrying
t= 1s admin: 500 ServerError|asking the provider to authenticate this login: server error: too many login attempts from this source; wait
t= 2s admin: 500 ServerError|asking the provider to authenticate this login: server error: too many login attempts from this source; wait
t= 3s admin: 500 ServerError|connecting to the provider at 127.0.0.1:45181: TLS handshake with the management API: Connection reset by pe
...
t=20s admin: 500 ServerError|connecting to the provider at 127.0.0.1:45181: TLS handshake with the management API: Connection reset by pe
attacker sent 163 in 21.1 s (7.7/s)
admin sign-ins during the flood: 0 accepted, 20 refused
```

Over 8 runs the attacker sent 7.7 to 8.2 requests a second and the admin was refused 20 of 20 every time (160 of 160). The principal's five runs in review saw the same: the first two or three refusals from the login bucket, the rest connection resets. So at this rate most of the refusals are the connection bucket's, not the login bucket's; the 1.25/s result above is the login bucket alone.

Without the flood, the same `login(MOCK_ADMIN_USER, MOCK_PASSWORD)` returns `LoggedIn` (`tests/session.rs`'s `a_login_yields_a_session_the_node_accepts`).

**Why it works:**
- `bins/wayfinder-web/src/session.rs:393-404`: each sign-in opens a new anonymous connection from the dashboard process, so the provider sees the dashboard's address and nothing of the visitor's.
- `libs/wayfinder-server/src/transport.rs:1285-1296`: an enrollment-tier `AuthenticateUser` spends the per-source login bucket (`LOGIN_BURST = 5`, `LOGIN_REFILL_PER_SEC = 1`, `:204,219`) and is refused once it is empty, whether the password is right or not. This is what refuses a slow flood (1.25/s) and the first seconds of a fast one.
- `libs/wayfinder-server/src/transport.rs:1898-1909` and `:513-516`: before any request is read, the listener admits each new connection through `PreAuthLimits::admit`, which spends the per-source connection bucket (`CONNECT_BURST = 20`, `CONNECT_REFILL_PER_SEC = 2`, `:258,264`) and drops the socket once it is empty. Since `session.rs:393-404` opens a new connection for every sign-in, all from the dashboard's address, a flood above two a second empties it in a few seconds, and from then on every sign-in fails at the TLS handshake. This is what refuses the rest of the fast flood.
- `bins/wayfinder-web/src/api.rs:96-130`: `login` forwards every call, with no limit of its own per visitor. `same_origin_only` and `known_host_only` (`server.rs:340-395`) stop a forged browser request, not a script that sets its own `Host` and sends no `Origin`.

**Limits:**
- Not run against `dash.wayfndr.dev` or any deployed system (rules of engagement). Cloudflare in front of the deployed dashboard may rate-limit or challenge at its edge. Nothing in this repository configures that (`infra/` has no rate-limit rule that I found), so I have not counted on it in either direction.
- The PoC drives the router in-process. Over a real socket each request also costs a TCP connection, which changes nothing here: the dashboard's own listener has no per-client limit either.
- Not tried: the same shape against `/api/begin_registration` and `/api/complete_registration`, which spend the per-source registration bucket (5 burst, one per 2 s, `transport.rs:229-241`) from the same dashboard address. By the code it should shut invitees out the same way.
- Seen, not guessed: the eight-a-second flood does drain the per-source *connection* bucket (see the Output block). Not shown: what that does to the dashboard's other connections from the same address. By the code it should also refuse a signed-in session's or a `.wfauth` sign-in's connection whenever it reconnects during the flood, but the PoC only signs in, so that consequence is stated, not demonstrated.
- With known user names the attacker can also lock those accounts for 900 s per 5 attempts (`users/store.rs:128-132`). I did not file that separately; it is the per-account lockout working as designed 06 §5.2 asked, and this finding needs no user name.

**Suggested owner:** security-engineer (`libs/wayfinder-server` transport limits, and the dashboard's sign-in path in `bins/wayfinder-web`). One direction, for the owner to judge: the dashboard limits sign-ins per visitor (by peer address, or the forwarded client address from a proxy the operator names) before it opens a connection to the provider at all, so one visitor can spend neither the shared login bucket nor the shared connection bucket. A per-visitor limit on `AuthenticateUser` at the provider alone would not stop this PoC: the provider cannot tell visitors apart, and at eight a second the dashboard's connections are refused before `AuthenticateUser` is read.
