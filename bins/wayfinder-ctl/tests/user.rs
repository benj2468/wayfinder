//! The `wayfinderctl user` account lifecycle, driven against an in-process
//! provider over real TLS.
//!
//! **These commands have no offline mode.** Every one of them is an RPC to a
//! running provider, and the reason is the failure the state-file version had:
//! a provider holds the whole CA snapshot in memory and rewrites it whole on
//! every login, issuance and revocation, so an edit made to the file beside it
//! was discarded by the provider's next write — silently, taking the operator's
//! change with it, or taking the provider's issued-certificate log with it in
//! the other order. Neither is detectable by whoever ran the command.
//!
//! What made that seem necessary was a bootstrap loop: the first account cannot
//! be created *by an account*, because creating one needs the credential it
//! creates. It is broken from the other side instead — an operator on the
//! provider host holds the node's own identity seed, which authenticates at the
//! self-key tier and may invoke every request. The first test here is that
//! claim, driven end to end.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod provider;

use wayfinder_auth::Keypair;
use wayfinder_client::Client;
use wayfinder_client::Identity;
use wayfinder_protos::wayfinder::v1alpha::authenticate_user_response::Outcome;
use wayfinderctl::Command;
use wayfinderctl::Endpoint;
use wayfinderctl::output::OutputFormat;
use wayfinderctl::run_query;
use wayfinderctl::user::RoleArg;
use wayfinderctl::user::UserCommand;

use provider::spawn_provider;

/// Run one `user` subcommand against `endpoint`, returning what it rendered.
async fn user(endpoint: &Endpoint, cmd: UserCommand) -> anyhow::Result<String> {
    run_query(Command::User(cmd), endpoint, OutputFormat::Human).await
}

/// The roster, as `user list` renders it.
async fn roster(endpoint: &Endpoint) -> String {
    user(endpoint, UserCommand::List).await.unwrap()
}

/// Create an account through the real binary, with its password on stdin.
///
/// Through the binary because a password is the one input that cannot come from
/// the library path: the prompt reads `/dev/tty`, and `--password-stdin` is
/// about the process's own stdin, which a test harness cannot replace.
fn add_account(endpoint: &Endpoint, seed_path: &std::path::Path, username: &str, admin: bool) {
    use std::io::Write;

    let mut args = vec![
        "--connect".to_string(),
        endpoint.addr.to_string(),
        "--identity".to_string(),
        seed_path.display().to_string(),
        "user".to_string(),
        "add".to_string(),
        "--username".to_string(),
        username.to_string(),
        "--no-totp".to_string(),
        "--password-stdin".to_string(),
    ];
    if admin {
        args.push("--admin".to_string());
    }
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_wayfinder-ctl"))
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"hunter2\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "user add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Write the node's identity seed where the CLI can present it, the way it sits
/// on a real provider host at `/var/lib/wayfinder/identity.seed`.
fn seed_file(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("identity.seed");
    std::fs::write(&path, [9u8; 32]).unwrap();
    path
}

/// **The first administrator is created over the management API**, by an
/// operator holding nothing but the node's own identity seed.
///
/// This is the test the whole change rests on. The account store starts empty,
/// so there is no credential to authenticate with and no account to create one
/// — the loop that made `wayfinderctl user add --state <file>` look unavoidable.
/// The way out is that the operator running it is on the provider host, and the
/// host holds the node's seed: the self-key tier is admitted to every request,
/// so the provider itself vouches for the operator standing at its console.
///
/// Driven through the real binary with a real seed file, because the claim is
/// about what an operator can actually type.
///
/// Multi-threaded on purpose: [`add_account`] blocks on the child process, and
/// the provider it is talking to lives in *this* process. On the default
/// single-threaded runtime the blocking wait would stop the listener from ever
/// accepting, and the two would deadlock.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_administrator_is_created_over_rpc_with_the_nodes_own_identity() {
    let endpoint = spawn_provider(None).await;
    let dir = tempfile::tempdir().unwrap();
    let seed = seed_file(dir.path());

    assert!(
        !roster(&endpoint).await.contains("rowan"),
        "the store starts empty"
    );

    add_account(&endpoint, &seed, "rowan", true);

    let listing = roster(&endpoint).await;
    assert!(listing.contains("rowan"), "got:\n{listing}");
    assert!(
        listing.contains("admin"),
        "and it holds the role the operator asked for:\n{listing}"
    );
}

/// The rest of the lifecycle runs over the same connection: role, status,
/// removal.
///
/// One test rather than four because what is under test is that each subcommand
/// reaches its RPC and the roster reflects it — the semantics of each change
/// (what a demotion revokes, what the guards refuse) belong to the authority's
/// own tests, where they can be asserted without a socket.
///
/// Multi-threaded for the reason the test above is.
#[tokio::test(flavor = "multi_thread")]
async fn the_account_lifecycle_runs_entirely_over_rpc() {
    let endpoint = spawn_provider(None).await;
    let dir = tempfile::tempdir().unwrap();
    let seed = seed_file(dir.path());
    // Two administrators: the guard refuses to demote or disable the last one,
    // and this test is about the commands rather than about that refusal.
    add_account(&endpoint, &seed, "rowan", true);
    add_account(&endpoint, &seed, "second", true);

    let out = user(
        &endpoint,
        UserCommand::SetRole {
            username: "rowan".into(),
            role: RoleArg::Viewer,
        },
    )
    .await
    .unwrap();
    assert!(out.contains("viewer"), "got: {out}");
    assert!(roster(&endpoint).await.contains("viewer"));

    // Restating a role is a success that says nothing changed.
    let out = user(
        &endpoint,
        UserCommand::SetRole {
            username: "rowan".into(),
            role: RoleArg::Viewer,
        },
    )
    .await
    .unwrap();
    assert!(out.contains("already"), "got: {out}");

    user(
        &endpoint,
        UserCommand::Disable {
            username: "rowan".into(),
        },
    )
    .await
    .unwrap();
    assert!(roster(&endpoint).await.contains("disabled"));

    user(
        &endpoint,
        UserCommand::Enable {
            username: "rowan".into(),
        },
    )
    .await
    .unwrap();
    assert!(!roster(&endpoint).await.contains("disabled"));

    user(
        &endpoint,
        UserCommand::Remove {
            username: "rowan".into(),
        },
    )
    .await
    .unwrap();
    let listing = roster(&endpoint).await;
    assert!(!listing.contains("rowan"), "got:\n{listing}");

    // And a name that is not on file is an error rather than a silent success.
    assert!(
        user(
            &endpoint,
            UserCommand::SetRole {
                username: "nobody".into(),
                role: RoleArg::Admin,
            },
        )
        .await
        .is_err()
    );
}

/// Invitations are minted, listed and revoked over the wire too.
///
/// The invite path is the one that matters most for a *first* administrator —
/// it is how an account's second factor reaches its owner without the operator
/// ever holding it — so it must work against a running provider, which is
/// exactly what the offline version could not do.
#[tokio::test]
async fn invitations_are_minted_and_revoked_over_rpc() {
    let endpoint = spawn_provider(None).await;

    let minted = user(
        &endpoint,
        UserCommand::Invite {
            username: "rowan".into(),
            admin: true,
            session_ttl: 0,
            invite_ttl: 0,
        },
    )
    .await
    .unwrap();
    let token = minted
        .lines()
        .find_map(|l| l.trim().strip_prefix("token: "))
        .unwrap_or_else(|| panic!("no token in:\n{minted}"))
        .trim();
    assert!(!token.is_empty());
    assert!(
        !minted.contains("otpauth://"),
        "the operator must not be shown the second factor:\n{minted}"
    );

    let listing = user(&endpoint, UserCommand::Invites).await.unwrap();
    assert!(listing.contains("rowan"), "got:\n{listing}");

    user(
        &endpoint,
        UserCommand::RevokeInvite {
            username: "rowan".into(),
        },
    )
    .await
    .unwrap();
    let listing = user(&endpoint, UserCommand::Invites).await.unwrap();
    assert!(!listing.contains("rowan"), "got:\n{listing}");
}

/// **There is no `--state` flag left to reach a CA state file with.**
///
/// The regression test for the whole change. Every `user` subcommand used to
/// take one, and passing it while a provider was running silently discarded
/// either the operator's change or the provider's certificate log. Removing the
/// commands is not enough on its own — what must not come back is the flag, so
/// this asserts the CLI rejects it rather than trusting that nobody re-adds it.
#[test]
fn there_is_no_state_file_flag() {
    for subcommand in ["list", "set-role", "remove", "add", "invite"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_wayfinder-ctl"))
            .args(["user", subcommand, "--state", "/tmp/ca-state.json"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "`user {subcommand} --state` was accepted; the offline path is back"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--state") || stderr.contains("unexpected argument"),
            "the refusal should name the flag, got: {stderr}"
        );
    }
}

/// An account holder cannot sign in under the key of a device they do not
/// hold, even one the authority has no record of, such as a device certified
/// offline with `wayfinderctl cert`.
///
/// A session certificate is for the address its key derives, so a login that
/// succeeded here would give the account a session at the device's address, and
/// ending that session would revoke the device (wf-68te).
#[tokio::test]
async fn a_login_cannot_name_the_key_of_a_device_certified_offline() {
    let endpoint = spawn_provider(None).await;
    let mut operator = Client::connect_tls(&endpoint.addr, &endpoint.node_key, &endpoint.identity)
        .await
        .unwrap();
    operator
        .create_user("rowan", "hunter2", false, 0, true)
        .await
        .unwrap();

    let own = Identity {
        seed: [5u8; 32],
        cert: Vec::new(),
    };
    let session = Keypair::from_seed(&own.seed);
    let device = Keypair::from_seed(&[6u8; 32]);
    let mut client = Client::connect_tls(&endpoint.addr, &endpoint.node_key, &own)
        .await
        .unwrap();

    let refused = client
        .authenticate_user(
            "rowan",
            "hunter2",
            "",
            &device.ed_pubkey(),
            &device.x_pubkey(),
        )
        .await;
    assert!(refused.is_err(), "got: {refused:?}");
    let certs = operator.list_certs().await.unwrap().certs;
    assert!(certs.is_empty(), "nothing was minted: {certs:?}");

    // The same account and password, with the key this client does hold.
    let issued = client
        .authenticate_user(
            "rowan",
            "hunter2",
            "",
            &session.ed_pubkey(),
            &session.x_pubkey(),
        )
        .await
        .unwrap();
    assert!(
        matches!(issued.outcome, Some(Outcome::Issued(_))),
        "got: {issued:?}"
    );
}

/// Sign `username` in on `endpoint` under the session seed `seed`, and store
/// the session under `config` with `not_before` of zero, so a test can tell a
/// renewed session's metadata (the provider's real clock) from the original.
async fn stored_session(
    endpoint: &Endpoint,
    config: &std::path::Path,
    username: &str,
    seed: [u8; 32],
) -> wayfinderctl::session::Session {
    let keys = Keypair::from_seed(&seed);
    let mut client = Client::connect_tls(
        &endpoint.addr,
        &endpoint.node_key,
        &Identity {
            seed,
            cert: Vec::new(),
        },
    )
    .await
    .unwrap();
    let response = client
        .authenticate_user(username, "hunter2", "", &keys.ed_pubkey(), &keys.x_pubkey())
        .await
        .unwrap();
    let Some(Outcome::Issued(issued)) = response.outcome else {
        panic!("login refused: {response:?}");
    };
    let cert = wayfinder_auth::MembershipCert::from_bytes(&issued.cert).unwrap();
    let meta = wayfinderctl::session::SessionMeta {
        username: username.to_string(),
        provider: endpoint.addr.to_string(),
        provider_key: endpoint
            .node_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        not_before: 0,
        not_after: cert.not_after.get(),
    };
    wayfinderctl::session::store(config, &seed, &issued.cert, &meta).unwrap();
    wayfinderctl::session::load(config).unwrap().unwrap()
}

/// An enrolled provider holding the account `username` (password `hunter2`,
/// no second factor), and an operator connection to it under the node's own
/// key.
///
/// Enrolled, because only a provider with a trust anchor verifies the session
/// certificate a renewal is made over: an un-enrolled one admits it at the
/// enrollment tier, where `RenewSession` is not. On the real clock, because the
/// transport judges that certificate by it.
async fn provider_with_account(username: &str) -> (Endpoint, Client) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let endpoint = provider::spawn_provider_at(None, true, true, now).await;
    let own_key = Identity {
        seed: [9u8; 32],
        cert: Vec::new(),
    };
    let mut operator = Client::connect_tls(&endpoint.addr, &endpoint.node_key, &own_key)
        .await
        .unwrap();
    operator
        .create_user(username, "hunter2", false, 0, true)
        .await
        .unwrap();
    (endpoint, operator)
}

/// **A session inside its renewal window is renewed at its provider** and the
/// renewed certificate replaces it on disk, under the same keys (wf-107).
#[tokio::test]
async fn a_session_due_renewal_is_renewed_and_stored() {
    let (endpoint, _operator) = provider_with_account("rowan").await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored_session(&endpoint, dir.path(), "rowan", [5u8; 32]).await;
    let due = session.meta.not_after - 1;

    let renewed = wayfinderctl::renew_session_if_due(dir.path(), session, due).await;

    let cert = wayfinder_auth::MembershipCert::from_bytes(&renewed.cert).unwrap();
    assert_ne!(renewed.meta.not_before, 0, "the session was not renewed");
    assert_eq!(renewed.meta.not_before, cert.not_before.get());
    assert_eq!(renewed.meta.not_after, cert.not_after.get());
    assert_eq!(
        renewed.seed, [5u8; 32],
        "a renewal keeps the session's keys"
    );
    assert_eq!(
        cert.ed_pubkey,
        Keypair::from_seed(&[5u8; 32]).ed_pubkey(),
        "the renewed certificate names the session's own key"
    );
    let on_disk = wayfinderctl::session::load(dir.path()).unwrap().unwrap();
    assert_eq!(on_disk.cert, renewed.cert, "the renewal is stored");
    assert_eq!(on_disk.meta.not_before, renewed.meta.not_before);
}

/// A session outside its renewal window is left alone: nothing is asked of
/// the provider, so a fresh session costs no extra connection.
#[tokio::test]
async fn a_fresh_session_is_not_renewed() {
    let (endpoint, _operator) = provider_with_account("rowan").await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored_session(&endpoint, dir.path(), "rowan", [5u8; 32]).await;
    let cert = session.cert.clone();

    let kept = wayfinderctl::renew_session_if_due(dir.path(), session, 1).await;

    assert_eq!(kept.cert, cert);
    assert_eq!(kept.meta.not_before, 0);
}

/// **A refused renewal keeps the session it was asked for**, on disk and in
/// hand: it is still inside its window, so the command goes ahead, and a
/// revoked session is refused by the node it is presented to, not here.
#[tokio::test]
async fn a_refused_renewal_keeps_the_stored_session() {
    let (endpoint, mut operator) = provider_with_account("rowan").await;
    let dir = tempfile::tempdir().unwrap();
    let session = stored_session(&endpoint, dir.path(), "rowan", [5u8; 32]).await;
    let (cert, due) = (session.cert.clone(), session.meta.not_after - 1);
    operator.revoke_user_sessions("rowan").await.unwrap();

    let kept = wayfinderctl::renew_session_if_due(dir.path(), session, due).await;

    assert_eq!(kept.cert, cert);
    assert_eq!(kept.meta.not_before, 0);
    let on_disk = wayfinderctl::session::load(dir.path()).unwrap().unwrap();
    assert_eq!(on_disk.cert, cert, "nothing was written");
}
