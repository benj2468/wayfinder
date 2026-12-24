//! Checks the HTTP surface the browser actually talks to.
//!
//! `tests/snapshot.rs` proves the node-facing half — that a poll reads a real
//! node correctly. This proves the browser-facing half: that the server function
//! is routed, that the node connection reaches it through leptos context, and
//! that what comes back deserializes into the same [`NodeSnapshot`] the browser
//! will decode.
//!
//! Between them is the bug this file exists for: everything can be individually
//! correct while the context is provided on only one of the two router arms, so
//! the dashboard renders and every poll fails.
//!
//! The router is driven in-process with `tower`'s `oneshot` rather than over a
//! socket — same code path, no port to race on.

#![cfg(feature = "mock-node")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::Request;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use tower::ServiceExt;
use wayfinder_web::snapshot::NodeSnapshot;

/// A poll issued the way the browser issues it comes back as a decodable
/// snapshot.
#[tokio::test]
async fn fetch_snapshot_server_fn_answers_over_http() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the server function is routed and the connection reached it"
    );

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let snapshot: NodeSnapshot = serde_json::from_slice(&body)
        .expect("the response is the snapshot the browser will decode");

    assert_eq!(snapshot.routing.entries.len(), 1);
    assert_eq!(
        snapshot
            .node_info
            .expect("node info present")
            .num_originators,
        2
    );
}

/// The dashboard page itself still renders — the server-function route must not
/// shadow the page routes.
#[tokio::test]
async fn dashboard_page_renders() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("wf-tabs"),
        "the tab bar rendered: {html:.400}"
    );
}

/// The header names no node, because the address it used to name is the
/// dashboard's own dial target rather than the node's identity.
///
/// On a deployment where this process and the node share a host that address is
/// `127.0.0.1:7700`, which says nothing about which node is on screen and reads
/// as though the mesh itself were loopback. It is still shown on the Overview
/// tab, as "Management API", which is what it actually is.
#[tokio::test]
async fn the_header_does_not_name_the_dial_address() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);

    // By class rather than by the address itself: the label is fetched by an
    // effect in the browser, so the server renders the element empty and only
    // its absence is assertable here.
    assert!(
        !html.contains("wf-header-node"),
        "no node label in the header: {html:.400}"
    );
    assert!(
        html.contains("wf-header-status"),
        "the liveness indicator it sat beside is untouched: {html:.400}"
    );
}

/// Every tab route is served, rather than falling through to the 404 view.
///
/// A typo'd route path renders the fallback with a 200, so status alone would
/// not catch it — the tab bar is what proves the shell rendered around a real
/// route.
#[tokio::test]
async fn every_tab_route_is_served() {
    // Enumerated from the tables the tab bar draws from, rather than repeated
    // here: a tab added to one and not the other is exactly the drift this
    // test exists to catch, and a hand-written list cannot catch it.
    let paths: Vec<String> = wayfinder_web::ROUTER_TABS
        .iter()
        .chain(wayfinder_web::PROVIDER_TABS.iter())
        .map(|tab| format!("/{}", tab.path))
        .collect();

    for path in paths {
        let path = path.as_str();
        let conn = common::serve_mock_node().await;
        let app = wayfinder_web::server::build_router(
            common::test_leptos_options(),
            common::static_access(conn),
            common::test_hosts(),
        );

        let response = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{path} is served");

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("wf-tabs"), "{path} rendered the shell");
        assert!(!html.contains("Not found."), "{path} is a real route");
    }
}

/// A gate flip reaches the node over the same server-function path.
///
/// The read path and the write path share the connection but not the code, so
/// a snapshot that works proves nothing about a mutation that does not.
#[tokio::test]
async fn set_link_gate_server_fn_answers_over_http() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/set_link_gate")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(Body::from("iface_idx=0&gate=TxOgm&value=false"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the mutation is routed and reached the node"
    );
}

/// The enrollment token comes back from its own endpoint, and only from there.
///
/// Two halves of one property: the polled snapshot no longer carries the
/// secret, and an operator can still get it. Testing only the first would leave
/// a dashboard that cannot hand a joining node the token it needs; testing only
/// the second would not notice the value riding every poll as well.
#[tokio::test]
async fn the_enrollment_token_is_served_only_by_its_own_endpoint() {
    let conn = common::serve_mock_provider_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let snapshot = app
        .clone()
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = snapshot.into_body().collect().await.unwrap().to_bytes();
    assert!(
        !String::from_utf8_lossy(&body).contains(wayfinder_web::mock::MOCK_ENROLLMENT_TOKEN),
        "the once-a-second poll carries no secret"
    );

    let revealed = app
        .oneshot(
            Request::post("/api/reveal_enrollment_token")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revealed.status(), StatusCode::OK);
    let body = revealed.into_body().collect().await.unwrap().to_bytes();
    let token: Option<String> = serde_json::from_slice(&body).expect("the browser decodes this");
    assert_eq!(
        token.as_deref(),
        Some(wayfinder_web::mock::MOCK_ENROLLMENT_TOKEN),
        "and asking hands over the value"
    );
}

/// The wasm bundle is served `no-cache`, so a browser revalidates it instead of
/// pairing a cached copy with freshly rendered markup.
///
/// This is the guard on the nastiest failure this crate has: hydration is a
/// *walk* over the markup the server wrote, so a bundle from a different build
/// desynchronises from it and panics partway through. By then the tab bar has
/// its click handlers, so every tab swallows its click and navigates nowhere —
/// a dashboard that looks completely normal and is entirely dead.
///
/// The bundle URL never changes (`/pkg/wayfinder-web.wasm`), and the file
/// handler sets no freshness of its own, so browsers fall back to a heuristic
/// (a fraction of the file's age) and Chrome's plain reload does not revalidate
/// subresources at all — which is precisely how a rebuild lands new markup
/// against an old bundle. `no-cache` still lets the 10 MB body be cached; it
/// only requires the conditional request that catches the swap.
#[tokio::test]
async fn the_wasm_bundle_is_revalidated_rather_than_reused_blind() {
    let site = common::SiteRoot::new();
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        site.options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::get("/pkg/wayfinder-web.wasm")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the bundle is served from site-root"
    );
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("private, no-cache"),
        "kept out of shared caches, and revalidated before a cached copy is reused"
    );
}

/// Revalidating the bundle costs a `304`, not another copy of it.
///
/// This is what makes the `no-cache` above affordable. Without conditional-request
/// support, "revalidate every load" would mean re-downloading a multi-megabyte
/// wasm file on every page view — over a mesh link, in the worst case.
#[tokio::test]
async fn revalidating_the_bundle_costs_a_304_not_another_copy() {
    let site = common::SiteRoot::new();
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        site.options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let first = app
        .clone()
        .oneshot(
            Request::get("/pkg/wayfinder-web.wasm")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let etag = first
        .headers()
        .get("etag")
        .expect("the bundle is served with a validator to revalidate against")
        .to_str()
        .unwrap()
        .to_owned();

    let second = app
        .oneshot(
            Request::get("/pkg/wayfinder-web.wasm")
                // Weak, as a proxy that compressed the body sends it back.
                .header("if-none-match", format!("W/{etag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        second.status(),
        StatusCode::NOT_MODIFIED,
        "an unchanged bundle is not sent again"
    );
    let body = second.into_body().collect().await.unwrap().to_bytes();
    assert!(body.is_empty(), "and carries no body");
}

/// A bundle that changed is sent again even though its mtime did not.
///
/// Every file in a Nix store path is dated 1970, so a date cannot tell two
/// builds apart. A `304` here pairs a new page with an old bundle, for good.
#[tokio::test]
async fn a_new_bundle_with_the_old_mtime_is_sent_again() {
    let site = common::SiteRoot::new();
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        site.options(),
        common::static_access(conn),
        common::test_hosts(),
    );
    let get = |header: &str, value: &str| {
        app.clone().oneshot(
            Request::get("/pkg/wayfinder-web.wasm")
                .header(header, value)
                .body(Body::empty())
                .unwrap(),
        )
    };

    site.write_bundle(b"old build");
    let old = get("accept", "*/*").await.unwrap();
    let etag = old.headers()["etag"].to_str().unwrap().to_owned();
    assert!(
        !old.headers().contains_key("last-modified"),
        "no date is offered as a validator"
    );

    site.write_bundle(b"new build");
    for (header, value) in [
        ("if-none-match", etag.as_str()),
        // What a browser that cached a bundle before `ETag` existed sends.
        ("if-modified-since", "Thu, 01 Jan 1970 00:00:01 GMT"),
    ] {
        let response = get(header, value).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{header}");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"new build", "{header}");
    }
}

/// The page itself must not be cached either: served stale, it would hand the
/// browser markup from one build and hydration from another just as surely.
#[tokio::test]
async fn the_page_is_revalidated_rather_than_reused_blind() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/security").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "the rendered page carries no blind freshness"
    );
}

/// The favicon keeps its own long cache: it is the one asset whose content is
/// not tied to a build, and re-fetching it on every cold tab is pure waste.
#[tokio::test]
async fn the_favicon_keeps_its_long_cache() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/favicon.svg").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=86400"),
        "not swept up by the no-cache rule for build artifacts"
    );
}

/// The favicon is served from the crate's own route rather than the static-file
/// fallback, so it resolves in every deployment: a plain `cargo build` of the
/// `ssr` binary has no populated `site-root` to serve it from.
#[tokio::test]
async fn favicon_is_served() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/favicon.svg").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml"),
        "served as an image, not as the fallback's text/html error page"
    );

    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("<svg"),
        "the response body is the mark itself"
    );
}

/// The page points at that favicon. Serving it and linking it are separate
/// mistakes: either alone leaves a blank tab icon.
#[tokio::test]
async fn dashboard_page_links_the_favicon() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let markup = String::from_utf8_lossy(&body);

    assert!(
        markup.contains(r#"rel="icon""#),
        "the document declares a favicon"
    );
    assert!(
        markup.contains("/favicon.svg"),
        "and points it at the route that serves one"
    );
}

/// The header carries the mark, not just the wordmark.
#[tokio::test]
async fn dashboard_page_renders_the_logo() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let markup = String::from_utf8_lossy(&body);

    assert!(
        markup.contains("wf-logo"),
        "the header renders the logo component"
    );
    assert!(
        markup.contains(wayfinder_web::components::logo::MARK_PATH),
        "and it draws the real mark geometry"
    );
}

/// A cross-site POST to a server function is refused before it reaches the
/// node.
///
/// `#[server]` defaults to a form encoding, which is a CORS *simple request*:
/// no preflight, so no opt-in from this side, and `server_fn` checks neither
/// `Origin` nor a token of its own. Without this gate any page an operator
/// happens to visit can drive `revoke_node`, `set_config` or the enrollment
/// panel at whatever node this dashboard holds the identity for.
#[tokio::test]
async fn a_cross_site_post_to_a_server_fn_is_refused() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/set_link_gate")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", "http://evil.example")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from("iface_idx=0&gate=TxOgm&value=false"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a cross-site mutation never reaches the node"
    );
}

/// A page served from a *sibling origin* — another port on this same host, or
/// a neighbouring subdomain — is refused too.
///
/// `same-site` is not `same-origin`: a hostile page on `localhost:3000` is as
/// foreign to this dashboard as one on the open internet, and it is the more
/// plausible of the two on a developer's machine.
#[tokio::test]
async fn a_same_site_post_from_another_origin_is_refused() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/set_link_gate")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", "http://127.0.0.1:3000")
                .header("sec-fetch-site", "same-site")
                .body(Body::from("iface_idx=0&gate=TxOgm&value=false"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// A foreign `Origin` is refused even from a browser too old to send
/// `Sec-Fetch-Site` — the two checks are independent, not a fallback chain.
#[tokio::test]
async fn a_foreign_origin_alone_is_refused() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", "http://evil.example")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The dashboard's own page keeps working: its polls carry the origin it was
/// served from, and that origin is the listen address.
#[tokio::test]
async fn a_same_origin_post_is_served() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .header("host", common::TEST_LISTEN)
                .header("origin", format!("http://{}", common::TEST_LISTEN))
                .header("sec-fetch-site", "same-origin")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// A request carrying neither header is served.
///
/// Deliberate, and the reason it is safe is narrow: every browser able to make
/// a cross-site request at all sends at least one of the two, and a client that
/// sends neither — `curl`, a script — has no ambient credentials for a forgery
/// to borrow in the first place. Refusing here would buy nothing and break
/// every non-browser caller.
#[tokio::test]
async fn a_request_with_no_origin_headers_is_served() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// A request for a host the dashboard was not configured to answer to is
/// refused — the defence against DNS rebinding, which turns even a loopback
/// bind into a remotely reachable one.
#[tokio::test]
async fn a_foreign_host_is_refused() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("host", "rebind.evil.example")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The host check covers the rendered pages too, not just the server-function
/// route: a rebound name that could load the dashboard could read every panel
/// on it.
#[tokio::test]
async fn a_foreign_host_is_refused_on_a_page_route_too() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::get("/security")
                .header("host", "rebind.evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The port the browser names is not compared, so a published container port
/// or a reverse proxy on 443 does not need its own allowlist entry. The *name*
/// is what a rebinding attack has to control, and the name is what is checked.
#[tokio::test]
async fn the_host_is_matched_by_name_not_by_port() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::get("/")
                .header("host", "127.0.0.1:9999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// A name the operator named — `--allowed-host`, for the reverse proxy the
/// posture doc says any non-loopback deployment needs — is served, and its
/// origin is same-origin for the checks above.
#[tokio::test]
async fn an_operator_named_host_is_served() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts().allow(["wayfinder.example"]),
    );

    let response = app
        .oneshot(
            Request::post("/api/snapshot")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .header("host", "wayfinder.example")
                .header("origin", "https://wayfinder.example")
                .body(Body::from("since_seq=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// Server functions answer to `POST` alone.
///
/// No server function uses a GET encoding today, so the arm was unreachable —
/// and it would have become a CSRF amplifier the moment one did, because a GET
/// endpoint is forgeable from an `<img>` tag with no script at all.
#[tokio::test]
async fn server_fns_are_not_reachable_by_get() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::get("/api/snapshot?since_seq=0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "the GET arm is gone, and the page routes do not swallow /api"
    );
}

/// On a narrow screen the tab bar is a menu, not a strip that scrolls sideways.
///
/// The eight router tabs need ~720px of row; a phone has 390. The old bar met
/// that with `overflow-x: auto`, which does not fail loudly — it renders four
/// tabs and puts the other three behind a sideways scroll nothing on screen
/// says is there. A tab an operator cannot find is a tab they do not have.
///
/// So the bar carries a toggle that *names the tab it is on* and a list that
/// collapses behind it. Both are rendered on every viewport and the stylesheet
/// decides which is drawn, because the server has no way to know how wide the
/// screen is — and a layout that waits for wasm to find out would flash the
/// wrong one on the slowest devices, which are exactly the narrow ones.
#[tokio::test]
async fn the_tab_bar_collapses_behind_a_toggle_naming_the_current_tab() {
    for (path, title) in [
        ("/", "Overview"),
        ("/routing", "Routing"),
        ("/link-quality", "Link Quality"),
    ] {
        let conn = common::serve_mock_node().await;
        let app = wayfinder_web::server::build_router(
            common::test_leptos_options(),
            common::static_access(conn),
            common::test_hosts(),
        );

        let response = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);

        assert!(
            html.contains("wf-tabs-toggle"),
            "{path} renders the menu toggle: {html:.600}"
        );
        assert!(
            html.contains("wf-tab-list"),
            "{path} wraps the tabs in the collapsible list: {html:.600}"
        );
        // Closed on arrival, on the server and in the browser alike: the two
        // have to agree or hydration mismatches, which in this crate is a wasm
        // panic rather than a cosmetic reflow.
        assert!(
            html.contains(r#"aria-expanded="false""#),
            "{path} renders the menu closed: {html:.600}"
        );
        assert_eq!(
            current_tab_name(&html),
            Some(title.to_string()),
            "{path}'s toggle names the tab it is on: {html:.600}"
        );
    }
}

/// The toggle names the *scope's* tab, not a router tab, inside the provider
/// scope — the same one bar draws both, so a name derived from the wrong table
/// would read "Overview" on a page of the certificate authority.
#[tokio::test]
async fn the_tab_menu_names_a_provider_tab_inside_the_provider_scope() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );

    let response = app
        .oneshot(
            Request::get("/provider/members")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);

    assert_eq!(
        current_tab_name(&html),
        Some("Members".to_string()),
        "the provider tab, not a router one: {html:.600}"
    );
}

/// The text the menu toggle carries, with leptos' hydration markers stripped.
///
/// A dynamic text node is written as `<!>text<!>` by the SSR renderer so the
/// browser can find it again on hydration; the marker is an implementation
/// detail of that handshake, and asserting on the raw span would be asserting
/// on it.
fn current_tab_name(html: &str) -> Option<String> {
    let (_, rest) = html.split_once(r#"class="wf-tabs-current">"#)?;
    let (inner, _) = rest.split_once("</span>")?;
    let stripped = inner
        .split("<!")
        .map(|part| part.split_once('>').map_or(part, |(_, after)| after))
        .collect::<String>();
    Some(stripped.trim().to_string())
}
