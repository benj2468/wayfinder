//! A stand-in node, for tests and for developing the dashboard without hardware.
//!
//! Runs the production `wayfinder-server` TLS listener over a canned data
//! provider, so whatever drives it exercises the real handshake, framing and
//! dispatch rather than a stubbed client. The provider mirrors the `Mock` in
//! `libs/wayfinder-client/tests/transport.rs`, this repo's reference for one
//! that answers every RPC.
//!
//! Behind the off-by-default `mock-node` feature: it is a development tool, in
//! the same spirit as `libs/rylr998-sim`, and has no business in a release
//! build. `examples/mock_node.rs` is the runnable front end —
//! `cargo run -p wayfinder-web --features ssr,mock-node --example mock_node`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use tokio::sync::mpsc;
use tokio::sync::oneshot;
use wayfinder_protos::service::AlarmData;
use wayfinder_protos::service::AlarmKindData;
use wayfinder_protos::service::AlarmSeverityData;
use wayfinder_protos::service::AlarmSubjectData;
use wayfinder_protos::service::AlarmsData;
use wayfinder_protos::service::AuthorityDataProvider;
use wayfinder_protos::service::DeliveryDestinationData;
use wayfinder_protos::service::DeliveryFirstHopData;
use wayfinder_protos::service::DeliveryStatusData;
use wayfinder_protos::service::EgressDecisionData;
use wayfinder_protos::service::EnrollmentPolicyStatusData;
use wayfinder_protos::service::InterfaceThroughputData;
use wayfinder_protos::service::KeepAliveEntryData;
use wayfinder_protos::service::LinkFeaturesEntryData;
use wayfinder_protos::service::LinkQualityEntryData;
use wayfinder_protos::service::LogLevelData;
use wayfinder_protos::service::LogRecordData;
use wayfinder_protos::service::LogsData;
use wayfinder_protos::service::NeighborPathData;
use wayfinder_protos::service::NodeMetricsData;
use wayfinder_protos::service::NodeSecurityData;
use wayfinder_protos::service::OgmScheduleEntryData;
use wayfinder_protos::service::PendingCsrData;
use wayfinder_protos::service::PingSessionData;
use wayfinder_protos::service::PingStartData;
use wayfinder_protos::service::RenewalTargetData;
use wayfinder_protos::service::RouteResolutionData;
use wayfinder_protos::service::RouterReads;
use wayfinder_protos::service::RouterWrites;
use wayfinder_protos::service::RoutingEntryData;
use wayfinder_protos::service::RuntimeConfigData;
use wayfinder_protos::service::SecurityStatusData;
use wayfinder_protos::service::TableOccupancyData;
use wayfinder_protos::service::TokenUpdate;
use wayfinder_protos::wayfinder::v1alpha::EncryptionLink;
use wayfinder_protos::wayfinder::v1alpha::EncryptionMember;
use wayfinder_protos::wayfinder::v1alpha::EncryptionMode;
use wayfinder_protos::wayfinder::v1alpha::EncryptionStatus;
use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;
use wayfinder_server::MeshAuthority;

/// The seed of the mock node's own identity, whose keys and key binding
/// (design 75) `GetSecurityStatus` reports. A real seed rather than made-up
/// key bytes, because a provider checks the binding a client enrolling this
/// node carries, so a fake one would be refused. A test fixture, never a real
/// key.
const MOCK_NODE_SEED: [u8; 32] = [0x11; 32];

/// The mock node's own identity; see [`MOCK_NODE_SEED`].
fn mock_identity() -> wayfinder_auth::Keypair {
    wayfinder_auth::Keypair::from_seed(&MOCK_NODE_SEED)
}

/// The mesh root seed of [`Mock::authority`]. A test fixture, never a real key.
const MESH_ROOT_SEED: [u8; 32] = [0x33; 32];

/// The mesh id [`Mock::authority`] certifies for.
pub const MOCK_MESH_ID: u32 = 0xBEEF;

/// The enrollment token [`Mock::provider`] requires.
///
/// Distinctive on purpose: the provider panel copies this value without ever
/// rendering it, so a test asserts on its *absence* from the markup. A token of
/// "token" would match too much to prove anything.
pub const MOCK_ENROLLMENT_TOKEN: &str = "mock-join-secret-9f3a";

/// The administrator account [`Mock::login_provider`] carries.
pub const MOCK_ADMIN_USER: &str = "ops";

/// The read-only account [`Mock::login_provider`] carries, so the viewer tier
/// — otherwise unreachable without a second account — can be driven end to end.
pub const MOCK_VIEWER_USER: &str = "watcher";

/// The password both [`Mock::login_provider`] accounts are created with.
pub const MOCK_PASSWORD: &str = "hunter2-correct-horse";

/// How long a session [`Mock::login_provider`] issues stays valid.
pub const MOCK_SESSION_TTL_SECS: u64 = 3600;

/// A provider with one originator, one link-quality row and one interface, so
/// every field a snapshot reads has a distinguishable value to land in.
///
/// Stateful only where the dashboard *writes*: a security setting changed here
/// is remembered and reported back, so the Security tab can be developed
/// against the same read-your-write behavior a real node has. Everything the
/// dashboard only reads stays canned.
pub struct Mock {
    /// The security posture and enrollment policy, as changed through
    /// `SetConfig`.
    security: SecurityStatusData,
    /// The CSR queue, present only on the provider flavor. `None` makes the
    /// enrollment RPCs error, the way they do on a plain member.
    ///
    /// Kept in step with `security.enrollment`, because on a real node the two
    /// come from the same fact: a node either is a certificate authority — with
    /// a policy *and* a queue — or is not, and a mock that reported a policy
    /// while refusing to list requests would let the dashboard get the
    /// combination wrong without any test noticing.
    pending_csrs: Option<Vec<PendingCsrData>>,
    /// The shared enrollment token, kept beside the status rather than on it —
    /// the polled status says only whether one is set, and this is what
    /// `reveal_enrollment_token` hands over when asked.
    enrollment_token: Option<String>,
    /// A real certificate authority, on the flavor that has one
    /// ([`Mock::authority`]).
    ///
    /// The canned `pending_csrs` above are enough to *render* a provider, but
    /// not to be one: enrollment is a conversation — submit, park, approve,
    /// collect — and a canned answer cannot hold state across it. So the flavor
    /// that an enrolling node talks to runs the production `CertAuthority` and
    /// really signs.
    ca: Option<wayfinder_server::CertAuthority>,
    /// The alarm board this mock reports.
    ///
    /// Empty on every flavor, because "nothing is wrong" is the state a real
    /// node is in nearly all the time and the one the dashboard has to render
    /// convincingly. [`Mock::raising`] is the other half — it composes onto any
    /// flavor, so the two states can be compared without a second node.
    alarms: AlarmsData,
    /// Whether the one interface tracks deliveries, as changed through
    /// `SetConfig`.
    track_data: bool,
}

impl Default for Mock {
    /// A plain member: authenticated, but no certificate authority.
    fn default() -> Self {
        Self {
            security: SecurityStatusData {
                auth_enabled: true,
                mesh_id: 0xABCD,
                // The address this node's own key derives — the same value
                // `node_id` reports, because a node has one address and it is a
                // function of its key (design 09 §5).
                node_mac: mock_identity().derived_mac().0.to_vec(),
                cert_not_after: 1_800_000_000,
                // A healthy node: its certificate has most of its life left, so
                // the Security tab's default flavor renders the expiry plainly
                // rather than the renewal-due wording.
                cert_due_renewal: false,
                revocation_count: 0,
                nodes: vec![NodeSecurityData {
                    node_id: vec![0, 0, 0, 0, 0, 2],
                    verified: true,
                    cert_not_after: 1_800_000_000,
                    revoked: false,
                    revocation_not_after: 0,
                }],
                require_auth: true,
                lazy_cert_distribution: false,
                enrollment: None,
                own_ed_pubkey: mock_identity().ed_pubkey().to_vec(),
                own_x_pubkey: mock_identity().x_pubkey().to_vec(),
                own_key_binding_sig: mock_identity().key_binding_sig().to_vec(),
                self_revoked: false,
                self_revocation_not_after: 0,
                // Enrolled online, so the node knows where it renews — the
                // ordinary state for a node the dashboard enrolled, and the one
                // whose Security tab has a target to render.
                renewal_requests_sent: 0,
                renewal_replies_accepted: 0,
                renewal_provider: Some(RenewalTargetData {
                    address: "ca.example:7700".into(),
                    node_key: [9u8; 32],
                }),
            },
            enrollment_token: None,
            pending_csrs: None,
            ca: None,
            alarms: AlarmsData::default(),
            track_data: false,
        }
    }
}

impl Mock {
    /// A node with mesh authentication switched off.
    ///
    /// Mirrors exactly what `RouterAdapter::security_status` reports when the
    /// router has no `OgmAuth`: the posture flags stand, and every field that
    /// describes an identity is left at its default — an *empty* `node_mac`,
    /// a zero mesh id, and no per-node rows at all. The emptiness is the point:
    /// the Security tab's other flavors all have an identity to render, so this
    /// is the only one that exercises the fields being absent.
    pub fn unauthenticated() -> Self {
        Self {
            security: SecurityStatusData {
                auth_enabled: false,
                mesh_id: 0,
                node_mac: Vec::new(),
                cert_not_after: 0,
                // No certificate at all, so nothing to renew.
                cert_due_renewal: false,
                revocation_count: 0,
                nodes: Vec::new(),
                require_auth: false,
                lazy_cert_distribution: false,
                enrollment: None,
                // An un-enrolled node still has an identity of its own — that
                // is exactly what it asks a provider to certify — so this is
                // populated even though every other identity field is empty.
                own_ed_pubkey: mock_identity().ed_pubkey().to_vec(),
                own_x_pubkey: mock_identity().x_pubkey().to_vec(),
                own_key_binding_sig: mock_identity().key_binding_sig().to_vec(),
                self_revoked: false,
                self_revocation_not_after: 0,
                // Never enrolled, so nowhere to renew: the credential and the
                // provider that issued it arrive together or not at all.
                renewal_requests_sent: 0,
                renewal_replies_accepted: 0,
                renewal_provider: None,
            },
            enrollment_token: None,
            pending_csrs: None,
            ca: None,
            alarms: AlarmsData::default(),
            track_data: false,
        }
    }

    /// A certificate authority: an enrollment policy with a token and hand
    /// approval, and one request waiting.
    ///
    /// The configuration with the most for an operator to look at, so every
    /// control on the Security tab has something real to act on.
    pub fn provider() -> Self {
        Self {
            security: SecurityStatusData {
                enrollment: Some(EnrollmentPolicyStatusData {
                    auto_approve: false,
                    cert_ttl_secs: 86_400,
                    enrollment_token_set: true,
                }),
                ..Self::default().security
            },
            enrollment_token: Some(MOCK_ENROLLMENT_TOKEN.to_string()),
            pending_csrs: Some(vec![PendingCsrData {
                node_mac: vec![0, 0, 0, 0, 0, 9],
                ed_pubkey: vec![0xab; 32],
                x_pubkey: vec![0xcd; 32],
                requested_at: 1_700_000_000,
            }]),
            ca: None,
            alarms: AlarmsData::default(),
            track_data: false,
        }
    }

    /// A certificate authority that really issues: the flavor an enrolling node
    /// is pointed at.
    ///
    /// `auto_approve` chooses which of the two enrollment paths it serves —
    /// signing on submission, or parking the request until an operator says
    /// yes. `token`, when set, is the enrollment token `submit_csr` requires
    /// before it will consider a request at all — the primary admission
    /// control for the whole feature.
    pub fn authority(auto_approve: bool, token: Option<&str>) -> Self {
        let mut ca = wayfinder_server::CertAuthority::new(
            &MESH_ROOT_SEED,
            MOCK_MESH_ID,
            86_400,
            token.map(str::to_string),
            auto_approve,
        );
        ca.set_now_unix(1_700_000_000);
        Self {
            security: SecurityStatusData {
                enrollment: Some(EnrollmentPolicyStatusData {
                    auto_approve,
                    cert_ttl_secs: 86_400,
                    enrollment_token_set: token.is_some(),
                }),
                ..Self::default().security
            },
            enrollment_token: token.map(str::to_string),
            pending_csrs: None,
            ca: Some(ca),
            alarms: AlarmsData::default(),
            track_data: false,
        }
    }

    /// A certificate authority carrying two user accounts — one administrator,
    /// one viewer — so a login can be driven end to end.
    ///
    /// On the *real* wall clock, unlike [`Mock::authority`]. A session
    /// certificate is verified by the node it is then used against, against
    /// that node's clock, so a fixed authority clock would mint credentials
    /// already expired the moment they are presented.
    ///
    /// `Clock::System` rather than a `set_now_unix(now)` snapshot taken here:
    /// the snapshot is read once at construction and then never moves, so
    /// `examples/mock_node.rs` — which runs for as long as somebody is poking at
    /// the dashboard — drifted a little further from the truth every minute, and
    /// its invitations never expired at all. Same freezing shape the real
    /// provider had, in the one stand-in meant to behave like it.
    pub fn login_provider() -> Self {
        let mut ca =
            wayfinder_server::CertAuthority::new(&MESH_ROOT_SEED, MOCK_MESH_ID, 86_400, None, true);
        // `Assume` rather than the `Ntp` policy a real node runs: this mock
        // exists to make the dashboard usable without a node, and it must mint
        // working credentials on a developer's laptop whether or not anything
        // is disciplining its clock.
        ca.set_clock(wayfinder_server::Clock::System(
            wayfinder_server::ClockTrust::Assume,
        ));
        for (username, role) in [
            (MOCK_ADMIN_USER, wayfinder_server::UserRole::Admin),
            (MOCK_VIEWER_USER, wayfinder_server::UserRole::Viewer),
        ] {
            ca.add_user(
                wayfinder_server::UserRecord::new(
                    username,
                    MOCK_PASSWORD,
                    role,
                    MOCK_SESSION_TTL_SECS,
                )
                .unwrap()
                // No second factor: a test has nowhere to enrol an
                // authenticator, which is the same reason the simulation's
                // accounts are created with `--no-totp`.
                .without_totp(),
            )
            .unwrap();
        }
        Self {
            security: SecurityStatusData {
                enrollment: Some(EnrollmentPolicyStatusData {
                    auto_approve: true,
                    cert_ttl_secs: 86_400,
                    enrollment_token_set: false,
                }),
                ..Self::default().security
            },
            enrollment_token: None,
            pending_csrs: None,
            ca: Some(ca),
            alarms: AlarmsData::default(),
            track_data: false,
        }
    }

    /// The same node, but with things going wrong: a board carrying one
    /// condition of each severity, one of each kind of subject, and one that
    /// has already gone quiet.
    ///
    /// A modifier rather than a flavor of its own, so it composes with whichever
    /// node the Security tab needs — what a node is and what is wrong with it
    /// are independent.
    ///
    /// The quiet row is the one worth having: a board that only ever showed
    /// firing conditions would let a client get away with rendering `active`
    /// wrong, and "fired ten minutes ago and stopped" is exactly what an
    /// operator who attached late came to find out.
    #[must_use]
    pub fn raising(mut self) -> Self {
        // A fixed instant, like the rest of the mock's data. Chosen so the
        // three rows straddle their hold windows: 1s since the critical one
        // (900s window), 20s since the warning (300s), and 120s since the info
        // one (60s) — which has therefore stopped.
        const NOW_MS: u64 = 620_000;

        self.alarms = AlarmsData {
            alarms: vec![
                AlarmData {
                    kind: AlarmKindData::ManagementAuthFailures,
                    severity: AlarmSeverityData::Critical,
                    subject: AlarmSubjectData::Peer(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09]),
                    first_ms: 240_000,
                    last_ms: 619_000,
                    count: 412,
                    detail: "denied=412 in 6m".into(),
                    active: true,
                },
                AlarmData {
                    kind: AlarmKindData::LinkErrors,
                    severity: AlarmSeverityData::Warning,
                    subject: AlarmSubjectData::Interface(1),
                    first_ms: 480_000,
                    last_ms: 600_000,
                    count: 27,
                    detail: "consecutive recv errors=27".into(),
                    active: true,
                },
                AlarmData {
                    kind: AlarmKindData::UnauthenticatedTraffic,
                    severity: AlarmSeverityData::Info,
                    subject: AlarmSubjectData::Peer(vec![0, 0, 0, 0, 0, 7]),
                    first_ms: 300_000,
                    last_ms: 500_000,
                    count: 3,
                    detail: "dropped=3".into(),
                    active: false,
                },
            ],
            dropped: 0,
            now_ms: NOW_MS,
        };
        self
    }

    /// The trust anchor this mock's own management server verifies clients
    /// against, or `None` for a flavor with no certificate authority behind it.
    ///
    /// A mock backed by a real CA is a node *enrolled in the mesh it signs
    /// for*, which is what a provider is: without the anchor it would refuse
    /// every certificate it had just issued, and a session obtained by logging
    /// in to it could not then be used against it.
    pub fn trust_anchor(&self) -> Option<wayfinder_auth::TrustAnchor> {
        self.ca.as_ref().map(|ca| {
            wayfinder_auth::Authority::from_seed(&MESH_ROOT_SEED, ca.mesh_id()).trust_anchor()
        })
    }
}

impl Mock {
    /// Apply an enrollment-policy update the way the certificate authority
    /// would, for the mock's `AuthorityCommand::SetEnrollmentPolicy` arm.
    ///
    /// Separate from `set_config` because the two halves are owned by different
    /// tasks on a real node: the connection task strips `config.enrollment` off
    /// the router half and sends it here instead. A mock whose authority arm
    /// acknowledged the command without applying it would report the *old*
    /// policy on the next poll — a broken control that looks like a working
    /// one, which is the one thing this mock exists to rule out.
    pub fn apply_enrollment_policy(
        &mut self,
        update: &wayfinder_protos::service::EnrollmentPolicyData,
    ) -> Result<(), String> {
        let policy = self
            .security
            .enrollment
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?;
        if let Some(auto_approve) = update.auto_approve {
            policy.auto_approve = auto_approve;
        }
        if let Some(ttl) = update.cert_ttl_secs {
            policy.cert_ttl_secs = ttl;
        }
        // The flag and the value move together, as they do on a real node where
        // both come from one `Option<SharedSecret>` — but they travel
        // separately: the polled status says only that a token is set, and the
        // value is handed out by `reveal_enrollment_token`.
        match &update.enrollment_token {
            Some(TokenUpdate::Clear) => {
                policy.enrollment_token_set = false;
                self.enrollment_token = None;
            }
            Some(TokenUpdate::Set(token)) => {
                policy.enrollment_token_set = true;
                self.enrollment_token = Some(token.expose().to_string());
            }
            None => {}
        }
        Ok(())
    }
}

impl RouterReads for Mock {
    /// The address [`MOCK_NODE_SEED`]'s identity derives, not an invented constant.
    ///
    /// A real node routes under the address its identity key derives (design 09
    /// §5), so a mock that reported anything else would be modelling a node from
    /// before that rule — and would make every enrollment test pass or fail for
    /// reasons no live node shares. `enroll::request` refuses such a node
    /// outright, which is how this was found.
    fn node_id(&self) -> Vec<u8> {
        mock_identity().derived_mac().0.to_vec()
    }

    fn num_originators(&self) -> u32 {
        2
    }

    fn auth_locked(&self) -> bool {
        true
    }

    fn routing_table(&self) -> Vec<RoutingEntryData> {
        vec![RoutingEntryData {
            destination: vec![0, 0, 0, 0, 0, 2],
            next_hop: vec![0, 0, 0, 0, 0, 3],
            tq: 240,
            last_seqno: 17,
            paths: vec![NeighborPathData {
                neighbor_id: vec![0, 0, 0, 0, 0, 3],
                tq: 240,
                last_seqno: 17,
                proven: true,
            }],
        }]
    }

    fn link_quality_table(&self) -> Vec<LinkQualityEntryData> {
        vec![LinkQualityEntryData {
            neighbor_id: vec![0, 0, 0, 0, 0, 3],
            iface_idx: 0,
            ewma_quality: Some(200),
            sample_count: 9,
            iface_name: "lora0".into(),
        }]
    }

    fn link_features_table(&self) -> Vec<LinkFeaturesEntryData> {
        vec![LinkFeaturesEntryData {
            iface_idx: 0,
            tx_ogm: true,
            rx_ogm: true,
            tx_data: false,
            rx_data: true,
            track_data: self.track_data,
            tx_keepalive_interval_ms: Some(2000),
            iface_name: "lora0".into(),
        }]
    }

    fn delivery_status(&self) -> DeliveryStatusData {
        DeliveryStatusData {
            boot_epoch: Some(7),
            destinations: vec![DeliveryDestinationData {
                destination: vec![0, 0, 0, 0, 0, 2],
                untracked_frames: 0,
                first_hops: vec![DeliveryFirstHopData {
                    first_hop: vec![0, 0, 0, 0, 0, 3],
                    first_seqno: 0,
                    sent: 1234,
                    delivered: 987,
                    judged: 1200,
                    ratio: Some(204),
                    ratio_age_ms: Some(1500),
                }],
            }],
            ..Default::default()
        }
    }

    fn encryption_status(&self) -> EncryptionStatus {
        EncryptionStatus {
            mode: EncryptionMode::Check as i32,
            members: vec![EncryptionMember {
                mac: vec![0, 0, 0, 0, 0, 3],
                ..Default::default()
            }],
            links: vec![EncryptionLink {
                iface_idx: 0,
                keys_held: 1,
                plain_frames_sent: 2,
                ..Default::default()
            }],
            end_to_end: Some(Default::default()),
        }
    }

    fn keepalive_table(&self) -> Vec<KeepAliveEntryData> {
        vec![KeepAliveEntryData {
            neighbor_id: vec![0, 0, 0, 0, 0, 3],
            ms_since_last_heard: 4200,
            interval_estimate_ms: 1000,
            missed: true,
        }]
    }

    fn ogm_schedule(&self) -> Vec<OgmScheduleEntryData> {
        vec![OgmScheduleEntryData {
            iface_idx: 0,
            current_interval_ms: 4000,
            min_interval_ms: 1000,
            max_interval_ms: 64000,
            iface_name: "lora0".into(),
        }]
    }

    fn throughput(&self) -> Vec<InterfaceThroughputData> {
        vec![InterfaceThroughputData {
            iface_idx: 0,
            rx_bps: 1500.0,
            rx_fps: 12.0,
            tx_bps: 800.0,
            tx_fps: 6.0,
            iface_name: "lora0".into(),
            tx_busy_drops: 3,
            tx_failed_drops: 1,
            tx_drop_ratio: 0.125,
        }]
    }

    fn node_metrics(&self) -> NodeMetricsData {
        NodeMetricsData {
            uptime_secs: 7384,
            neighbor_count: 1,
            unverified_neighbor_count: 0,
            originators: TableOccupancyData {
                used: 1,
                capacity: 128,
            },
            broadcast_dedup: TableOccupancyData {
                used: 1,
                capacity: 128,
            },
            local_mcast_groups: TableOccupancyData {
                used: 0,
                capacity: 16,
            },
            mcast_memberships: TableOccupancyData {
                used: 0,
                capacity: 64,
            },
            tq_min: 240,
            tq_max: 240,
            tq_mean: 240.0,
            paths_max: 1,
            paths_mean: 1.0,
            oversize_drops: 2,
            relay_oversize_drops: 4,
            cert_store: TableOccupancyData {
                used: 3,
                capacity: 64,
            },
            in_flight_cert_requests: TableOccupancyData {
                used: 1,
                capacity: 16,
            },
            pending_cert_replies: TableOccupancyData {
                used: 2,
                capacity: 16,
            },
            cert_req_rate: 0.25,
            cert_reply_rate: 0.75,
            untaggable_drop_rate: 0.0,
            seqno_resyncs: 0,
            staging_drops: 0,
            revocation_mismatch_neighbors: 0,
            revocation_repairs: 0,
            ogm_refloods_suppressed: 0,
            ogm_echoes_dropped: 0,
            ogm_tails_malformed: 0,
            broadcast_dedup_evictions: 0,
            broadcast_seqno_refusals: 0,
            proofs_swept: 0,
            unjudged_cert_admissions: 0,
        }
    }

    fn resolve_route(&self, _destination: &[u8]) -> Option<RouteResolutionData> {
        Some(RouteResolutionData {
            next_hop: vec![0, 0, 0, 0, 0, 3],
            egress: Some(EgressDecisionData::Interface(0)),
        })
    }

    fn security_status(&self) -> SecurityStatusData {
        self.security.clone()
    }

    /// This mock runs no ping session, and says so rather than
    /// fabricating one — a handle that always resolved would hide exactly
    /// the displaced-session case the handle exists to expose.
    fn ping_session(&self, _session_seq: u32) -> Option<PingSessionData> {
        None
    }

    fn runtime_config_active(&self) -> bool {
        false
    }

    fn clock_posture(&self) -> wayfinder_protos::service::ClockPostureData {
        // A mock with no clock policy to report: `At` matches the `true` it
        // reports for `clock_trusted`, so the two do not contradict.
        wayfinder_protos::service::ClockPostureData::At
    }

    fn clock_trusted(&self) -> bool {
        true
    }

    fn alarms(&self) -> AlarmsData {
        self.alarms.clone()
    }

    fn logs(&self, since_seq: u64, max_records: u32) -> LogsData {
        let snapshot = wayfinder_log::logs_since(since_seq, max_records as usize);
        LogsData {
            records: snapshot
                .records
                .into_iter()
                .map(|r| LogRecordData {
                    seq: r.seq,
                    uptime_ms: r.uptime_ms,
                    level: match r.level {
                        wayfinder_log::Level::Error => LogLevelData::Error,
                        wayfinder_log::Level::Warn => LogLevelData::Warn,
                        wayfinder_log::Level::Info => LogLevelData::Info,
                        wayfinder_log::Level::Debug => LogLevelData::Debug,
                        wayfinder_log::Level::Trace => LogLevelData::Trace,
                    },
                    target: r.target.as_str().into(),
                    message: r.message.as_str().into(),
                })
                .collect(),
            next_seq: snapshot.next_seq,
            dropped: snapshot.dropped,
            filter: wayfinder_log::current_spec().as_str().into(),
            boot_id: snapshot.boot_id,
        }
    }
}

impl RouterWrites for Mock {
    fn set_time(&mut self, _installer_unix: u64) -> Result<(), String> {
        Ok(())
    }

    fn set_config(&mut self, config: RuntimeConfigData) -> Result<(), String> {
        // Applied to the reported status, so the dashboard's next poll shows
        // the change — a mock that accepted every write and reported the same
        // state forever would make a broken control look like a working one.
        if let Some(require_auth) = config.require_auth {
            self.security.require_auth = require_auth;
        }
        if let Some(lazy) = config.lazy_cert_distribution {
            self.security.lazy_cert_distribution = lazy;
        }
        if let Some(track) = config.link_features.and_then(|lf| lf.track_data) {
            self.track_data = track;
        }
        if config.enrollment.is_some() {
            // Mirrors `RouterAdapter::set_config`. The authority's state lives
            // on the authority, and the connection task strips this field and
            // forwards it as an `AuthorityCommand::SetEnrollmentPolicy` — so
            // one arriving here means the caller had no authority to apply it.
            // Refused rather than ignored, exactly as a real node refuses, or
            // the mock would answer `Empty` to a policy nothing applied.
            return Err("node is not a certificate-authority provider".to_string());
        }
        Ok(())
    }

    /// Accepts a session and echoes back what was asked for, defaulting
    /// zeroes the way a real node does, but never emits anything: there is
    /// no mesh behind this mock to probe.
    fn start_ping(
        &mut self,
        destination: &[u8],
        count: u32,
        interval_ms: u32,
        timeout_ms: u32,
        payload_bytes: u32,
    ) -> Result<PingStartData, String> {
        if destination.len() != 6 {
            return Err("destination must be a 6-byte node identifier".into());
        }
        Ok(PingStartData {
            session_seq: 1,
            count: if count == 0 { 5 } else { count },
            interval_ms: if interval_ms == 0 { 1_000 } else { interval_ms },
            timeout_ms: if timeout_ms == 0 { 5_000 } else { timeout_ms },
            payload_bytes: if payload_bytes == 0 {
                16
            } else {
                payload_bytes
            },
        })
    }

    /// Nothing to cancel: these mocks run no session. Distinct from a mock
    /// that cancelled anything asked of it, which would hide the wrong-handle
    /// case the handle exists to catch.
    fn cancel_ping(&mut self, _session_seq: u32) -> Option<PingSessionData> {
        None
    }

    fn set_log_level(&mut self, directives: &str) -> Result<String, String> {
        wayfinder_log::set_filter(directives)
            .map(|()| wayfinder_log::current_spec().as_str().to_string())
            .map_err(|e| format!("{e}"))
    }

    /// Install a certificate, the way a node does when it is enrolled.
    ///
    /// An empty seed means the node keeps the identity it has, so the reported
    /// keys are left alone; a seed that *is* supplied replaces them, exactly as
    /// a real node's would be re-derived. Reporting that faithfully is the
    /// point — it is how a test can tell which of the two happened.
    fn set_auth(
        &mut self,
        seed: &[u8],
        cert: &[u8],
        trust_anchor: &[u8],
        provider: Option<wayfinder_protos::service::RenewalProviderData>,
        _installer_unix: u64,
    ) -> Result<(), String> {
        let anchor = wayfinder_auth::TrustAnchor::from_bytes(trust_anchor)
            .ok_or_else(|| "unable to parse trust anchor".to_string())?;
        let cert = wayfinder_auth::MembershipCert::from_bytes(cert)
            .ok_or_else(|| "unable to parse membership cert".to_string())?;
        if !seed.is_empty() {
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| "seed must be exactly 32 bytes".to_string())?;
            let kp = wayfinder_auth::Keypair::from_seed(&seed);
            self.security.own_ed_pubkey = kp.ed_pubkey().to_vec();
            self.security.own_x_pubkey = kp.x_pubkey().to_vec();
            self.security.own_key_binding_sig = kp.key_binding_sig().to_vec();
        }
        // Certifying the identity already held (an empty seed) must keep the
        // address that identity runs under, exactly as `RouterAdapter::set_auth`
        // requires. Enforced here rather than assumed: a mock that silently
        // adopted whatever MAC a certificate named would let an enrollment test
        // pass against a certificate a real node refuses, which is precisely the
        // failure this mock exists to catch early.
        if seed.is_empty() && cert.node_mac.to_vec() != self.node_id() {
            return Err("certificate MAC does not match the MAC this node runs under".to_string());
        }
        self.security.auth_enabled = true;
        self.security.mesh_id = anchor.mesh_id;
        self.security.node_mac = cert.node_mac.to_vec();
        self.security.cert_not_after = cert.not_after.get();
        // Replaced with the credential, never merged — the rule a real node
        // applies, so an enrollment test here fails the same way one would
        // against a node. The token half is dropped rather than stored: what a
        // read reports is the target, and this mock answers reads.
        self.security.renewal_provider = provider.map(|p| p.target);
        Ok(())
    }
}

impl AuthorityDataProvider for Mock {
    fn reveal_enrollment_token(
        &self,
    ) -> Result<wayfinder_protos::service::EnrollmentAdmission, String> {
        use wayfinder_protos::service::EnrollmentAdmission;
        use wayfinder_protos::service::SharedSecret;

        if self.security.enrollment.is_none() {
            return Err("node is not a certificate-authority provider".to_string());
        }
        Ok(match &self.enrollment_token {
            Some(token) => EnrollmentAdmission::Token(SharedSecret::new(token.clone())),
            None => EnrollmentAdmission::Open,
        })
    }
    fn get_trust_anchor(&self) -> Result<Vec<u8>, String> {
        match &self.ca {
            Some(ca) => Ok(ca.trust_anchor_bytes()),
            None => Ok(vec![0xab; 36]),
        }
    }
    fn list_pending_csrs(&self) -> Result<Vec<PendingCsrData>, String> {
        if let Some(ca) = &self.ca {
            return Ok(ca.list_pending());
        }
        self.pending_csrs
            .clone()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())
    }
    fn submit_csr(
        &mut self,
        node_mac: &[u8],
        ed_pubkey: &[u8],
        x_pubkey: &[u8],
        key_binding_sig: &[u8],
        enrollment_token: &str,
    ) -> Result<wayfinder_protos::service::CsrOutcome, String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .submit_csr(
                node_mac,
                ed_pubkey,
                x_pubkey,
                key_binding_sig,
                enrollment_token,
            )
    }
    fn authenticate_user(
        &mut self,
        username: &str,
        password: &str,
        totp_code: &str,
        ed_pubkey: &[u8],
        x_pubkey: &[u8],
    ) -> Result<wayfinder_protos::service::UserAuthOutcome, String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .authenticate_user(username, password, totp_code, ed_pubkey, x_pubkey)
    }
    fn list_users(&self) -> Result<Vec<wayfinder_protos::service::UserAccountData>, String> {
        match &self.ca {
            Some(ca) => Ok(MeshAuthority::list_users(ca)),
            None => Err("node is not a certificate-authority provider".to_string()),
        }
    }
    fn create_user(
        &mut self,
        username: &str,
        password: &str,
        admin: bool,
        session_ttl_secs: u64,
        no_totp: bool,
    ) -> Result<String, String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .create_user(username, password, admin, session_ttl_secs, no_totp)
    }
    fn remove_user(&mut self, username: &str) -> Result<(), String> {
        // The trait method, not the inherent one: the last-administrator guard
        // and the session revocation are both part of what a test driving this
        // mock is exercising, and only the trait method has either.
        //
        // The signed revocations are dropped, and that is correct *here* and
        // nowhere else: a mock has no router beside it and no mesh to flood
        // them to. What a test reads instead is the `revoked` flag they left on
        // the issued log, which is the same fact from the authority's side.
        MeshAuthority::remove_user(
            self.ca
                .as_mut()
                .ok_or_else(|| "node is not a certificate-authority provider".to_string())?,
            username,
        )
        .map(|_| ())
    }

    fn revoke_user_sessions(&mut self, username: &str) -> Result<u32, String> {
        MeshAuthority::revoke_user_sessions(
            self.ca
                .as_mut()
                .ok_or_else(|| "node is not a certificate-authority provider".to_string())?,
            username,
        )
        .map(|records| records.len() as u32)
    }
    fn approve_csr(&mut self, node_mac: &[u8], cert_ttl_secs: Option<u64>) -> Result<(), String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .approve_csr(node_mac, cert_ttl_secs)
    }
    fn create_user_invite(
        &mut self,
        username: &str,
        admin: bool,
        session_ttl_secs: u64,
        invite_ttl_secs: u64,
    ) -> Result<wayfinder_protos::service::UserInviteMintedData, String> {
        let role = if admin {
            wayfinder_server::UserRole::Admin
        } else {
            wayfinder_server::UserRole::Viewer
        };
        let minted = self
            .ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .create_user_invite(username, role, session_ttl_secs, invite_ttl_secs)?;
        Ok(wayfinder_protos::service::UserInviteMintedData {
            username: minted.username,
            token: minted.token,
            expires_at: minted.expires_at,
        })
    }
    fn list_user_invites(
        &self,
    ) -> Result<(Vec<wayfinder_protos::service::UserInviteData>, u32), String> {
        let ca = self
            .ca
            .as_ref()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?;
        let invites = ca
            .list_user_invites()
            .into_iter()
            .map(|i| wayfinder_protos::service::UserInviteData {
                username: i.username,
                admin: i.role == wayfinder_server::UserRole::Admin,
                session_ttl_secs: i.session_ttl_secs,
                created_at: i.created_at,
                expires_at: i.expires_at,
                started_at: i.started_at.unwrap_or(0),
                handle_expires_at: i.handle_expires_at.unwrap_or(0),
            })
            .collect();
        // The mock's own number rather than the authority's cap, which is
        // `pub(crate)` there. A dashboard reading "3 of 8" against a mock is
        // reading the shape, not the deployment's real headroom.
        Ok((invites, MOCK_INVITE_CAPACITY))
    }
    fn revoke_user_invite(&mut self, username: &str) -> Result<(), String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .revoke_user_invite(username)
    }
    fn begin_user_registration(
        &mut self,
        token: &str,
    ) -> Result<wayfinder_protos::service::RegistrationStartedData, String> {
        let started = self
            .ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .begin_user_registration(token)?;
        Ok(wayfinder_protos::service::RegistrationStartedData {
            username: started.username,
            totp_enrolment_uri: started.totp_enrolment_uri,
            handle: started.handle,
            handle_expires_at: started.handle_expires_at,
        })
    }
    fn complete_user_registration(
        &mut self,
        handle: &str,
        password: &str,
        totp_code: &str,
    ) -> Result<(), String> {
        self.ca
            .as_mut()
            .ok_or_else(|| "node is not a certificate-authority provider".to_string())?
            .complete_user_registration(handle, password, totp_code)
    }
}

/// Invitation-store capacity the mock reports.
///
/// Small on purpose: a dashboard developed against "0 of 128" never shows what
/// it looks like near the cap, which is the state the gauge exists for.
const MOCK_INVITE_CAPACITY: u32 = 8;

/// Grab an almost-certainly-free localhost port by binding to :0 and releasing.
pub fn free_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// Start a TLS management server backed by a plain-member [`Mock`] on an
/// ephemeral port.
///
/// Returns the address it bound and the node's Ed25519 public key, which a
/// client pins. Authentication is bootstrap-style: a client presents the node's
/// own seed, [`NODE_SEED`].
pub async fn serve_mock_node() -> (SocketAddr, [u8; 32]) {
    serve_mock_node_with(Mock::default()).await
}

/// As [`serve_mock_node`], but backed by a certificate-authority [`Mock`]: the
/// flavor with an enrollment policy and a CSR queue.
pub async fn serve_mock_provider_node() -> (SocketAddr, [u8; 32]) {
    serve_mock_node_with(Mock::provider()).await
}

/// As [`serve_mock_node`], but backed by [`Mock::login_provider`]: a node that
/// is its own certificate authority and holds user accounts, so a dashboard can
/// log in to it and then use the session against it.
pub async fn serve_mock_login_node() -> (SocketAddr, [u8; 32]) {
    serve_mock_node_with(Mock::login_provider()).await
}

/// Start a TLS management server backed by the given [`Mock`].
pub async fn serve_mock_node_with(mock: Mock) -> (SocketAddr, [u8; 32]) {
    let ck = wayfinder_tls_mgmt::certified_key_from_seed(&NODE_SEED).unwrap();
    let node_key = wayfinder_tls_mgmt::raw_ed25519_from_spki(ck.cert[0].as_ref()).unwrap();

    // Read before the mock moves into the service task: a mock backed by a CA
    // is enrolled in its own mesh, and the accept loop needs that anchor to
    // verify the certificates it issued.
    let anchor = mock.trust_anchor();

    let (query_tx, mut query_rx) =
        mpsc::channel::<(WayfinderRequest, oneshot::Sender<WayfinderResponse>)>(16);
    // One owner, two channels — the shape a real provider node has since the
    // certificate authority moved off the router's event loop: the connection
    // task classifies each request and sends it to the half that can answer it.
    let (authority_tx, mut authority_rx) = mpsc::channel::<wayfinder_server::AuthorityCommand>(16);
    tokio::spawn(async move {
        let mut provider = mock;
        loop {
            tokio::select! {
                Some((req, resp_tx)) = query_rx.recv() => {
                    let response = wayfinder_protos::service::handle_router(&mut provider, req)
                        .unwrap_or_else(|_| wayfinder_server::not_a_provider_response());
                    let _ = resp_tx.send(response);
                }
                Some(command) = authority_rx.recv() => match command {
                    wayfinder_server::AuthorityCommand::Request(req, reply) => {
                        let response =
                            wayfinder_protos::service::handle_authority(&mut provider, req)
                                .unwrap_or_else(|_| wayfinder_server::not_a_provider_response());
                        let _ = reply.send(response);
                    }
                    wayfinder_server::AuthorityCommand::SetEnrollmentPolicy(update, reply) => {
                        let _ = reply.send(provider.apply_enrollment_policy(&update));
                    }
                    // Unreachable in the mock: a mesh renewal arrives from a
                    // router loop, and this node has no mesh. Answered rather
                    // than ignored so nothing can hang on a dropped oneshot.
                    wayfinder_server::AuthorityCommand::RenewOverMesh { reply, .. } => {
                        let _ = reply.send(Ok(wayfinder_server::RenewalOutcome::Refused(
                            "the mock node does not renew over a mesh".into(),
                        )));
                    }
                },
                else => break,
            }
        }
    });

    // Router snapshot responder: nothing revoked, and an anchor only for a
    // flavor that has a mesh to be enrolled in.
    let (snapshot_tx, mut snapshot_rx) =
        mpsc::channel::<oneshot::Sender<wayfinder_server::AuthSnapshot>>(8);
    tokio::spawn(async move {
        while let Some(reply) = snapshot_rx.recv().await {
            let _ = reply.send(wayfinder_server::AuthSnapshot {
                own_key: Some(node_key),
                anchor,
                revoked: Vec::new(),
                own_mac: wayfinder_server::Mac([2, 0, 0, 0, 0, 1]),
            });
        }
    });

    let listener = wayfinder_server::bind_tcp_server(free_port())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = wayfinder_server::serve_tls_server_with_vpn(
            listener,
            NODE_SEED,
            snapshot_tx,
            query_tx,
            wayfinder_server::ServerServices {
                authority_tx: Some(authority_tx),
                // No shared read handle: this harness has no driver behind
                // the listener, so reads travel the query channel as they
                // always did.
                ..Default::default()
            },
        )
        .await;
    });

    (addr, node_key)
}

/// The mock node's identity seed. Fixed so a caller can write it to a file and
/// point a client at it; it is a test fixture, never a real key.
pub const NODE_SEED: [u8; 32] = [7u8; 32];
