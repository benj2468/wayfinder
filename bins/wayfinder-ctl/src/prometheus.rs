//! Rendering a node's reported state in the Prometheus text exposition format.
//!
//! Pure: a [`Snapshot`] of management-API responses in, a page of text out.
//! Fetching the snapshot and serving the page belong to [`crate::exporter`].
//!
//! Written by hand rather than through a metrics-registry crate, because a
//! registry holds instruments a process updates as it runs, and nothing here is
//! this process's own: every value is copied from a node at scrape time, and a
//! peer that leaves the mesh has to leave the page with it.
//!
//! Three rules decide what a series says:
//!
//! * **Unknown is absent, never zero.** A link with no signal measurement, or a
//!   certificate the node does not hold, yields no sample. The wire uses zero
//!   for several of these, and a `0` on a graph would read as a dead link or a
//!   certificate that expired in 1970.
//! * **Identifiers are labels; prose is not.** An alarm's `detail` changes with
//!   every observation, and as a label each wording would be a new time series.
//! * **Aggregates Prometheus can compute are left out**, such as node-wide
//!   throughput and the mean TQ. `sum` and `avg` over the series here say the
//!   same thing, and cannot disagree with them.

use std::fmt::Display;
use std::fmt::Write;

use wayfinder_protos::wayfinder::v1alpha::AlarmKind;
use wayfinder_protos::wayfinder::v1alpha::AlarmSeverity;
use wayfinder_protos::wayfinder::v1alpha::Alarms;
use wayfinder_protos::wayfinder::v1alpha::GetSecurityStatusResponse;
use wayfinder_protos::wayfinder::v1alpha::KeepAliveTable;
use wayfinder_protos::wayfinder::v1alpha::LinkQualityTable;
use wayfinder_protos::wayfinder::v1alpha::NodeInfo;
use wayfinder_protos::wayfinder::v1alpha::NodeMetrics;
use wayfinder_protos::wayfinder::v1alpha::RoutingTable;
use wayfinder_protos::wayfinder::v1alpha::Throughput;
use wayfinder_protos::wayfinder::v1alpha::alarm::Subject;

use crate::output::format_mac;

/// The `Content-Type` a page rendered here is served under.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Everything one scrape read from a node.
///
/// A `None` is a query the node answered with a refusal, which an older node or
/// a narrower credential can do for one query and not the rest. It is reported
/// as `wayfinder_collector_success 0` rather than failing the whole scrape.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    /// Identity, build and clock state.
    pub node_info: Option<NodeInfo>,
    /// Table occupancies and drop counters.
    pub metrics: Option<NodeMetrics>,
    /// Per-interface rates.
    pub throughput: Option<Throughput>,
    /// Per-neighbor, per-interface signal quality.
    pub links: Option<LinkQualityTable>,
    /// Per-neighbor heartbeat liveness.
    pub keepalive: Option<KeepAliveTable>,
    /// Every known destination and its selected path.
    pub routes: Option<RoutingTable>,
    /// The conditions the node believes are wrong.
    pub alarms: Option<Alarms>,
    /// Membership, revocation and certificate expiry.
    pub security: Option<GetSecurityStatusResponse>,
}

/// Render one scrape's page. `None` means the node could not be reached, and
/// yields `wayfinder_up 0` and nothing else.
pub fn render(snapshot: Option<&Snapshot>) -> String {
    let _ = snapshot;
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_protos::wayfinder::v1alpha::Alarm;
    use wayfinder_protos::wayfinder::v1alpha::BuildInfo;
    use wayfinder_protos::wayfinder::v1alpha::InterfaceThroughput;
    use wayfinder_protos::wayfinder::v1alpha::LinkQualityEntry;
    use wayfinder_protos::wayfinder::v1alpha::NeighborPath;
    use wayfinder_protos::wayfinder::v1alpha::NodeSecurity;
    use wayfinder_protos::wayfinder::v1alpha::RoutingEntry;
    use wayfinder_protos::wayfinder::v1alpha::TableOccupancy;

    /// Raw identifier bytes of node `n`.
    fn mac(n: u8) -> Vec<u8> {
        vec![0, 0, 0, 0, 0, n]
    }

    /// Whether `page` holds exactly this sample line.
    #[track_caller]
    fn assert_sample(page: &str, line: &str) {
        assert!(page.lines().any(|l| l == line), "no `{line}` in:\n{page}");
    }

    /// Assert no sample of `family` is present.
    #[track_caller]
    fn assert_no_family(page: &str, family: &str) {
        assert!(
            !page.lines().any(|l| l.starts_with(family)),
            "unexpected {family} in:\n{page}"
        );
    }

    /// The format's structural rules, checked over a whole page: every sample
    /// follows its own family's `HELP` and `TYPE`, no family is declared twice,
    /// no series repeats, only counters end in `_total`, and the page ends in a
    /// newline.
    fn assert_well_formed(page: &str) {
        let mut families = std::collections::HashSet::new();
        let mut series = std::collections::HashSet::new();
        let mut current = String::new();
        for line in page.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                current = rest.split(' ').next().unwrap().to_string();
                assert!(families.insert(current.clone()), "{current} declared twice");
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert_eq!(name, current, "TYPE follows its own HELP");
                assert_eq!(kind == "counter", name.ends_with("_total"), "{name}");
            } else {
                let (id, _value) = line.rsplit_once(' ').unwrap();
                assert_eq!(id.split('{').next().unwrap(), current, "stray: {line}");
                assert!(series.insert(id.to_string()), "duplicate series {id}");
            }
        }
        assert!(page.ends_with('\n'));
    }

    /// A snapshot with something in every section.
    fn full() -> Snapshot {
        Snapshot {
            node_info: Some(NodeInfo {
                node_id: mac(1),
                clock_trusted: true,
                build_info: Some(BuildInfo {
                    version: "v1.2.0".into(),
                    commit: "abc1234".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            metrics: Some(NodeMetrics {
                uptime_secs: 90,
                neighbor_count: 2,
                oversize_drops: 3,
                cert_req_rate: 0.5,
                originators: Some(TableOccupancy {
                    used: 2,
                    capacity: 64,
                }),
                cert_store: Some(TableOccupancy {
                    used: 0,
                    capacity: 0,
                }),
                ..Default::default()
            }),
            throughput: Some(Throughput {
                interfaces: vec![
                    InterfaceThroughput {
                        iface_idx: 0,
                        rx_bps: 1.5,
                        iface_name: "lora0".into(),
                        ..Default::default()
                    },
                    InterfaceThroughput {
                        iface_idx: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            links: Some(LinkQualityTable {
                entries: vec![
                    LinkQualityEntry {
                        neighbor_id: mac(2),
                        iface_idx: 0,
                        ewma_quality: Some(200),
                        sample_count: 7,
                        iface_name: "lora0".into(),
                    },
                    LinkQualityEntry {
                        neighbor_id: mac(2),
                        iface_idx: 1,
                        ewma_quality: None,
                        sample_count: 9,
                        iface_name: String::new(),
                    },
                ],
            }),
            keepalive: Some(KeepAliveTable {
                entries: vec![wayfinder_protos::wayfinder::v1alpha::KeepAliveEntry {
                    neighbor_id: mac(2),
                    ms_since_last_heard: 4200,
                    interval_estimate_ms: 1000,
                    missed: true,
                }],
            }),
            routes: Some(RoutingTable {
                entries: vec![
                    RoutingEntry {
                        destination: mac(3),
                        next_hop: mac(2),
                        tq: 180,
                        last_seqno: 5,
                        paths: vec![NeighborPath::default(); 2],
                    },
                    RoutingEntry {
                        destination: mac(4),
                        paths: vec![NeighborPath::default()],
                        ..Default::default()
                    },
                ],
            }),
            alarms: Some(Alarms {
                alarms: vec![
                    Alarm {
                        kind: AlarmKind::RevokedPeer as i32,
                        severity: AlarmSeverity::Critical as i32,
                        count: 12,
                        detail: "12 frames in 3s".into(),
                        active: true,
                        subject: Some(Subject::NodeId(mac(9))),
                        ..Default::default()
                    },
                    Alarm {
                        kind: AlarmKind::ClockUnsynchronized as i32,
                        severity: AlarmSeverity::Warning as i32,
                        count: 1,
                        ..Default::default()
                    },
                    Alarm {
                        kind: 9_999,
                        subject: Some(Subject::InterfaceIndex(1)),
                        ..Default::default()
                    },
                ],
                dropped: 4,
                now_ms: 90_000,
            }),
            security: Some(GetSecurityStatusResponse {
                auth_enabled: true,
                cert_not_after: 1_800_000_000,
                nodes: vec![
                    NodeSecurity {
                        node_id: mac(3),
                        verified: true,
                        cert_not_after: 1_900_000_000,
                        ..Default::default()
                    },
                    NodeSecurity {
                        node_id: mac(9),
                        revoked: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
        }
    }

    #[test]
    fn an_unreachable_node_is_down_and_nothing_else() {
        let page = render(None);
        assert_well_formed(&page);
        assert_sample(&page, "wayfinder_up 0");
        assert_eq!(page.lines().count(), 3, "{page}");
    }

    #[test]
    fn a_full_snapshot_is_well_formed() {
        assert_well_formed(&render(Some(&full())));
    }

    #[test]
    fn a_node_that_just_started_is_well_formed() {
        // Every table answered, and every table empty.
        let page = render(Some(&Snapshot {
            node_info: Some(NodeInfo::default()),
            metrics: Some(NodeMetrics::default()),
            throughput: Some(Throughput::default()),
            links: Some(LinkQualityTable::default()),
            keepalive: Some(KeepAliveTable::default()),
            routes: Some(RoutingTable::default()),
            alarms: Some(Alarms::default()),
            security: Some(GetSecurityStatusResponse::default()),
        }));
        assert_well_formed(&page);
        assert_sample(&page, "wayfinder_up 1");
    }

    #[test]
    fn node_level_values_are_rendered() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            r#"wayfinder_node_info{node="00:00:00:00:00:01",version="v1.2.0",commit="abc1234"} 1"#,
        );
        assert_sample(&page, "wayfinder_uptime_seconds 90");
        assert_sample(&page, "wayfinder_neighbors 2");
        assert_sample(&page, "wayfinder_oversize_drops_total 3");
        assert_sample(&page, "wayfinder_certificate_requests_per_second 0.5");
        assert_sample(&page, r#"wayfinder_table_entries{table="originators"} 2"#);
        assert_sample(&page, r#"wayfinder_table_capacity{table="originators"} 64"#);
    }

    /// 0/0 is how the wire says "auth is off, there is no such table", and a
    /// used/capacity ratio over it is NaN.
    #[test]
    fn a_table_that_does_not_exist_is_absent() {
        let page = render(Some(&full()));
        assert!(!page.contains(r#"table="cert_store""#), "{page}");
    }

    #[test]
    fn interfaces_carry_name_and_index() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            r#"wayfinder_interface_receive_bytes_per_second{interface="lora0",interface_index="0"} 1.5"#,
        );
        // Unnamed: the index alone, since an empty label is no label.
        assert_sample(
            &page,
            r#"wayfinder_interface_receive_bytes_per_second{interface_index="1"} 0"#,
        );
    }

    /// The API's own contract: absent quality is unknown, and must never be
    /// shown as zero.
    #[test]
    fn an_unmeasured_link_has_frames_but_no_quality() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            r#"wayfinder_link_quality{neighbor="00:00:00:00:00:02",interface="lora0",interface_index="0"} 200"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_link_receive_frames_total{neighbor="00:00:00:00:00:02",interface_index="1"} 9"#,
        );
        assert_eq!(page.matches("\nwayfinder_link_quality{").count(), 1);
    }

    #[test]
    fn a_route_with_no_selectable_path_is_unusable_and_has_no_quality() {
        let page = render(Some(&full()));
        let (up, down) = ("00:00:00:00:00:03", "00:00:00:00:00:04");
        assert_sample(
            &page,
            &format!(r#"wayfinder_route_usable{{destination="{up}"}} 1"#),
        );
        assert_sample(
            &page,
            &format!(r#"wayfinder_route_quality{{destination="{up}"}} 180"#),
        );
        assert_sample(
            &page,
            &format!(r#"wayfinder_route_paths{{destination="{up}"}} 2"#),
        );
        assert_sample(
            &page,
            &format!(
                r#"wayfinder_route_info{{destination="{up}",next_hop="00:00:00:00:00:02"}} 1"#
            ),
        );
        assert_sample(
            &page,
            &format!(r#"wayfinder_route_usable{{destination="{down}"}} 0"#),
        );
        assert!(!page.contains(&format!(r#"route_quality{{destination="{down}""#)));
    }

    #[test]
    fn keepalive_ages_are_in_seconds() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            r#"wayfinder_neighbor_last_heard_seconds{neighbor="00:00:00:00:00:02"} 4.2"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_neighbor_keepalive_missed{neighbor="00:00:00:00:00:02"} 1"#,
        );
    }

    #[test]
    fn alarms_name_their_kind_and_subject_but_not_their_detail() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            r#"wayfinder_alarm_active{kind="revoked_peer",severity="critical",node="00:00:00:00:00:09"} 1"#,
        );
        // Latched but no longer asserted, and about the node itself.
        assert_sample(
            &page,
            r#"wayfinder_alarm_active{kind="clock_unsynchronized",severity="warning"} 0"#,
        );
        // From a node newer than this build: shown, not hidden.
        assert_sample(
            &page,
            r#"wayfinder_alarm_active{kind="unknown_9999",severity="unspecified",interface_index="1"} 0"#,
        );
        assert_sample(&page, "wayfinder_alarms_dropped_total 4");
        assert!(!page.contains("12 frames in 3s"), "{page}");
    }

    #[test]
    fn certificate_expiry_is_absent_when_there_is_no_certificate() {
        let page = render(Some(&full()));
        assert_sample(
            &page,
            "wayfinder_certificate_expiry_timestamp_seconds 1800000000",
        );
        assert_sample(
            &page,
            r#"wayfinder_peer_certificate_expiry_timestamp_seconds{node="00:00:00:00:00:03"} 1900000000"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_peer_revoked{node="00:00:00:00:00:09"} 1"#,
        );
        assert!(
            !page.contains(r#"peer_certificate_expiry_timestamp_seconds{node="00:00:00:00:00:09""#)
        );

        let mut open = full();
        open.security = Some(GetSecurityStatusResponse::default());
        assert_no_family(
            &render(Some(&open)),
            "wayfinder_certificate_expiry_timestamp_seconds",
        );
    }

    #[test]
    fn a_refused_query_is_reported_and_the_rest_survives() {
        let mut partial = full();
        partial.alarms = None;
        let page = render(Some(&partial));
        assert_well_formed(&page);
        assert_sample(&page, "wayfinder_up 1");
        assert_sample(
            &page,
            r#"wayfinder_collector_success{collector="alarms"} 0"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_collector_success{collector="routes"} 1"#,
        );
        assert_no_family(&page, "wayfinder_alarm");
    }

    /// An interface name is operator-supplied text, and a node's build string
    /// is whatever its build said. Either could end the label early.
    #[test]
    fn label_values_are_escaped() {
        let mut odd = full();
        odd.throughput = Some(Throughput {
            interfaces: vec![InterfaceThroughput {
                iface_name: "a\"b\\c\nd".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_sample(
            &render(Some(&odd)),
            r#"wayfinder_interface_receive_bytes_per_second{interface="a\"b\\c\nd",interface_index="0"} 0"#,
        );
    }
}
