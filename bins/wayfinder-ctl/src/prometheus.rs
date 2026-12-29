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
use wayfinder_protos::wayfinder::v1alpha::DeliveryStatus;
use wayfinder_protos::wayfinder::v1alpha::GetSecurityStatusResponse;
use wayfinder_protos::wayfinder::v1alpha::KeepAliveTable;
use wayfinder_protos::wayfinder::v1alpha::LinkQualityTable;
use wayfinder_protos::wayfinder::v1alpha::NodeInfo;
use wayfinder_protos::wayfinder::v1alpha::NodeMetrics;
use wayfinder_protos::wayfinder::v1alpha::RoutingTable;
use wayfinder_protos::wayfinder::v1alpha::Throughput;
use wayfinder_protos::wayfinder::v1alpha::alarm::Subject;

use crate::output::delivery_counters;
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
    /// How much of the node's tracked traffic arrived.
    pub delivery: Option<DeliveryStatus>,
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
    let mut page = Page::default();
    page.gauge(
        "wayfinder_up",
        "Whether the node answered this scrape.",
        [(Labels::new(), flag(snapshot.is_some()))],
    );
    let Some(snapshot) = snapshot else {
        return page.0;
    };
    // Destructured so that a section added to `Snapshot` does not compile until
    // it is rendered here.
    let Snapshot {
        node_info,
        metrics,
        throughput,
        links,
        delivery,
        keepalive,
        routes,
        alarms,
        security,
    } = snapshot;
    page.gauge(
        "wayfinder_collector_success",
        "Whether the node answered this query, or refused it.",
        [
            ("node_info", node_info.is_some()),
            ("metrics", metrics.is_some()),
            ("throughput", throughput.is_some()),
            ("links", links.is_some()),
            ("delivery", delivery.is_some()),
            ("keepalive", keepalive.is_some()),
            ("routes", routes.is_some()),
            ("alarms", alarms.is_some()),
            ("security", security.is_some()),
        ]
        .map(|(name, answered)| (Labels::new().with("collector", name), flag(answered))),
    );
    if let Some(info) = node_info {
        render_node_info(&mut page, info);
    }
    if let Some(metrics) = metrics {
        render_metrics(&mut page, metrics);
    }
    if let Some(throughput) = throughput {
        render_throughput(&mut page, throughput);
    }
    if let Some(links) = links {
        render_links(&mut page, links);
    }
    if let Some(delivery) = delivery {
        render_delivery(&mut page, delivery);
    }
    if let Some(keepalive) = keepalive {
        render_keepalive(&mut page, keepalive);
    }
    if let Some(routes) = routes {
        render_routes(&mut page, routes);
    }
    if let Some(alarms) = alarms {
        render_alarms(&mut page, alarms);
    }
    if let Some(security) = security {
        render_security(&mut page, security);
    }
    page.0
}

/// Identity, build, and the two states in which a node looks healthy as a
/// router while refusing part of its job.
fn render_node_info(page: &mut Page, info: &NodeInfo) {
    let build = info.build_info.clone().unwrap_or_default();
    page.gauge(
        "wayfinder_node_info",
        "The node's identifier and the build it runs. Always 1.",
        [(
            Labels::new()
                .with("node", format_mac(&info.node_id))
                .with("version", build.version)
                .with("commit", build.commit),
            1,
        )],
    );
    page.gauge(
        "wayfinder_auth_locked",
        "Whether the node is inert because it must authenticate and holds no certificate.",
        [(Labels::new(), flag(info.auth_locked))],
    );
    page.gauge(
        "wayfinder_clock_trusted",
        "Whether the node will make credential decisions. 0 means its clock is not in sync.",
        [(Labels::new(), flag(info.clock_trusted))],
    );
}

/// Table occupancies, drop counters and certificate-traffic rates.
fn render_metrics(page: &mut Page, metrics: &NodeMetrics) {
    // Destructured without `..` so that a field added to the API does not
    // compile until somebody decides whether it is exported.
    let NodeMetrics {
        uptime_secs,
        neighbor_count,
        unverified_neighbor_count,
        originators,
        broadcast_dedup,
        local_mcast_groups,
        mcast_memberships,
        // Aggregates over the per-route series; see the module header.
        tq_min: _,
        tq_max: _,
        tq_mean: _,
        paths_max: _,
        paths_mean: _,
        oversize_drops,
        relay_oversize_drops,
        cert_store,
        in_flight_cert_requests,
        pending_cert_replies,
        cert_req_rate,
        cert_reply_rate,
        untaggable_drop_rate,
        seqno_resyncs,
        ogm_refloods_suppressed,
        ogm_echoes_dropped,
        ogm_tails_malformed,
        broadcast_dedup_evictions,
        broadcast_seqno_refusals,
        proofs_swept,
        unjudged_cert_admissions,
        staging_drops,
        revocation_mismatch_neighbors,
        revocation_repairs,
    } = metrics;

    page.gauge(
        "wayfinder_uptime_seconds",
        "How long the router has been running.",
        [(Labels::new(), uptime_secs)],
    );
    page.gauge(
        "wayfinder_neighbors",
        "Neighbors reachable in one hop.",
        [(Labels::new(), neighbor_count)],
    );
    page.gauge(
        "wayfinder_unverified_neighbors",
        "Neighbors heard that have not shown they hear this node back. Staying above zero means a one-way link.",
        [(Labels::new(), unverified_neighbor_count)],
    );
    page.gauge(
        "wayfinder_revocation_mismatch_neighbors",
        "Neighbors whose set of revocations has differed for ten minutes or longer. One of the two may still accept a revoked member.",
        [(Labels::new(), revocation_mismatch_neighbors)],
    );

    // A table with no capacity is one this node does not have: the certificate
    // tables read 0/0 while authentication is off.
    let tables = [
        ("originators", originators),
        ("broadcast_dedup", broadcast_dedup),
        ("local_mcast_groups", local_mcast_groups),
        ("mcast_memberships", mcast_memberships),
        ("cert_store", cert_store),
        ("in_flight_cert_requests", in_flight_cert_requests),
        ("pending_cert_replies", pending_cert_replies),
    ]
    .into_iter()
    .filter_map(|(name, table)| {
        table
            .as_ref()
            .map(|t| (Labels::new().with("table", name), t))
    })
    .filter(|(_, table)| table.capacity > 0);
    page.gauge(
        "wayfinder_table_entries",
        "Entries held in a fixed-size table.",
        tables.clone().map(|(labels, table)| (labels, table.used)),
    );
    page.gauge(
        "wayfinder_table_capacity",
        "Entries a fixed-size table can hold before it evicts or drops.",
        tables.map(|(labels, table)| (labels, table.capacity)),
    );

    for (name, help, value) in [
        (
            "wayfinder_oversize_drops_total",
            "Host frames dropped for being too large for the mesh. Climbing means the MTU is set too high.",
            oversize_drops,
        ),
        (
            "wayfinder_relay_oversize_drops_total",
            "Relayed frames dropped for being too large for the outbound link.",
            relay_oversize_drops,
        ),
        (
            "wayfinder_seqno_resyncs_total",
            "Sequence-number high-waters corrected. A fast climb can mean replayed frames.",
            seqno_resyncs,
        ),
        (
            "wayfinder_ogm_refloods_suppressed_total",
            "OGMs not passed on while the originator's high-water was under correction.",
            ogm_refloods_suppressed,
        ),
        (
            "wayfinder_ogm_echoes_dropped_total",
            "This node's own OGM re-floods heard back from a neighbor. Steadily non-zero is normal.",
            ogm_echoes_dropped,
        ),
        (
            "wayfinder_ogm_tails_malformed_total",
            "OGMs not passed on because a peer sent a tail that does not parse.",
            ogm_tails_malformed,
        ),
        (
            "wayfinder_broadcast_dedup_evictions_total",
            "Originators evicted from the full broadcast dedup table.",
            broadcast_dedup_evictions,
        ),
        (
            "wayfinder_broadcast_seqno_refusals_total",
            "Broadcasts refused because their sequence number was out of band.",
            broadcast_seqno_refusals,
        ),
        (
            "wayfinder_next_hop_proofs_swept_total",
            "Next-hop proofs dropped because the key behind them stopped being usable.",
            proofs_swept,
        ),
        (
            "wayfinder_unjudged_certificate_admissions_total",
            "Certificates admitted without checking their validity window, for want of a clock.",
            unjudged_cert_admissions,
        ),
        (
            "wayfinder_staging_drops_total",
            "Frames dropped because the board's outgoing buffer was full. Climbing means it has more to send than it can.",
            staging_drops,
        ),
        (
            "wayfinder_revocation_repairs_total",
            "Times the whole set of revocations was sent again to a neighbor that still differed.",
            revocation_repairs,
        ),
    ] {
        page.counter(name, help, [(Labels::new(), value)]);
    }

    for (name, help, value) in [
        (
            "wayfinder_certificate_requests_per_second",
            "Smoothed rate of certificate requests sent.",
            cert_req_rate,
        ),
        (
            "wayfinder_certificate_replies_per_second",
            "Smoothed rate of certificate replies sent.",
            cert_reply_rate,
        ),
        (
            "wayfinder_untaggable_drops_per_second",
            "Smoothed rate of frames dropped for want of a key shared with the next hop.",
            untaggable_drop_rate,
        ),
    ] {
        page.gauge(name, help, [(Labels::new(), value)]);
    }
}

/// Per-interface rates and drops. The rates are gauges because the node reports
/// a smoothed rate, not a running total: graph them directly, without `rate()`.
fn render_throughput(page: &mut Page, throughput: &Throughput) {
    let rows = || {
        throughput
            .interfaces
            .iter()
            .map(|i| (Labels::new().interface(&i.iface_name, i.iface_idx), i))
    };
    page.gauge(
        "wayfinder_interface_receive_bytes_per_second",
        "Smoothed receive rate, link headers included.",
        rows().map(|(labels, i)| (labels, i.rx_bps)),
    );
    page.gauge(
        "wayfinder_interface_receive_frames_per_second",
        "Smoothed receive rate in link frames.",
        rows().map(|(labels, i)| (labels, i.rx_fps)),
    );
    page.gauge(
        "wayfinder_interface_transmit_bytes_per_second",
        "Smoothed transmit rate, link headers included.",
        rows().map(|(labels, i)| (labels, i.tx_bps)),
    );
    page.gauge(
        "wayfinder_interface_transmit_frames_per_second",
        "Smoothed transmit rate in link frames.",
        rows().map(|(labels, i)| (labels, i.tx_fps)),
    );
    page.counter(
        "wayfinder_interface_transmit_drops_total",
        "Frames this node did not send: busy means no room on the medium, failed means the link did not work.",
        rows().flat_map(|(labels, i)| {
            [
                (labels.clone().with("reason", "busy"), i.tx_busy_drops),
                (labels.with("reason", "failed"), i.tx_failed_drops),
            ]
        }),
    );
    page.gauge(
        "wayfinder_interface_transmit_drop_ratio",
        "Share of recent frames that were not sent, 0 to 1.",
        rows().map(|(labels, i)| (labels, i.tx_drop_ratio)),
    );
}

/// Signal quality and frame counts per neighbor and interface.
fn render_links(page: &mut Page, links: &LinkQualityTable) {
    let rows = || {
        links.entries.iter().map(|e| {
            let labels = Labels::new()
                .with("neighbor", format_mac(&e.neighbor_id))
                .interface(&e.iface_name, e.iface_idx);
            (labels, e)
        })
    };
    page.gauge(
        "wayfinder_link_quality",
        "Smoothed signal quality, 0 to 255. Absent on a link that measures no signal.",
        rows().filter_map(|(labels, e)| Some((labels, e.ewma_quality?))),
    );
    page.counter(
        "wayfinder_link_receive_frames_total",
        "Frames received from this neighbor on this interface.",
        rows().map(|(labels, e)| (labels, e.sample_count)),
    );
}

/// Whether the node's own traffic arrives, and what it receives from the nodes
/// that track theirs.
fn render_delivery(page: &mut Page, delivery: &DeliveryStatus) {
    page.gauge(
        "wayfinder_delivery_tracking",
        "Whether the node can track its own traffic.",
        [(Labels::new(), flag(delivery.boot_epoch.is_some()))],
    );
    let hops = || {
        delivery.destinations.iter().flat_map(|dest| {
            dest.first_hops.iter().map(|hop| {
                let labels = Labels::new()
                    .with("destination", format_mac(&dest.destination))
                    .with("first_hop", format_mac(&hop.first_hop));
                (labels, hop)
            })
        })
    };
    page.gauge(
        "wayfinder_delivery_ratio",
        "Share of recent frames confirmed, 0 to 1. Absent until enough have been judged.",
        hops().filter_map(|(labels, hop)| Some((labels, f64::from(hop.ratio?) / 255.0))),
    );
    page.gauge(
        "wayfinder_delivery_ratio_age_seconds",
        "Time since the ratio last took in new frames. It drifts back to 1 in between.",
        hops().filter_map(|(labels, hop)| Some((labels, hop.ratio_age_ms? as f64 / 1000.0))),
    );
    page.counter(
        "wayfinder_delivery_sent_frames_total",
        "Tracked frames sent to this destination through this neighbor.",
        hops().map(|(labels, hop)| (labels, hop.sent)),
    );
    page.counter(
        "wayfinder_delivery_confirmed_frames_total",
        "Of those, the frames the destination confirmed.",
        hops().map(|(labels, hop)| (labels, hop.delivered)),
    );
    page.counter(
        "wayfinder_delivery_untracked_frames_total",
        "Frames sent to a tracked destination on an interface with tracking off.",
        delivery.destinations.iter().map(|dest| {
            let labels = Labels::new().with("destination", format_mac(&dest.destination));
            (labels, dest.untracked_frames)
        }),
    );
    page.counter(
        "wayfinder_delivery_received_frames_total",
        "Tracked frames received from this source.",
        delivery.sources.iter().map(|source| {
            let labels = Labels::new().with("source", format_mac(&source.source));
            (labels, source.received)
        }),
    );
    page.counter(
        "wayfinder_delivery_uncounted_total",
        "Tracked traffic missing from the counts, by reason.",
        delivery
            .counters
            .iter()
            .flat_map(delivery_counters)
            .map(|(reason, count)| (Labels::new().with("reason", reason), count)),
    );
}

/// Heartbeat liveness, for the neighbors that send heartbeats.
fn render_keepalive(page: &mut Page, keepalive: &KeepAliveTable) {
    let rows = || {
        keepalive.entries.iter().map(|e| {
            (
                Labels::new().with("neighbor", format_mac(&e.neighbor_id)),
                e,
            )
        })
    };
    page.gauge(
        "wayfinder_neighbor_last_heard_seconds",
        "Time since this neighbor's last heartbeat.",
        rows().map(|(labels, e)| (labels, e.ms_since_last_heard as f64 / 1000.0)),
    );
    page.gauge(
        "wayfinder_neighbor_keepalive_missed",
        "Whether this neighbor has missed its heartbeats for long enough that routes avoid it.",
        rows().map(|(labels, e)| (labels, flag(e.missed))),
    );
}

/// One row per known destination.
fn render_routes(page: &mut Page, routes: &RoutingTable) {
    let rows = || {
        routes.entries.iter().map(|e| {
            (
                Labels::new().with("destination", format_mac(&e.destination)),
                e,
            )
        })
    };
    // An empty next hop is how the node says no path is selectable. Its `tq` is
    // zero then, which would graph as a dead link rather than as no answer.
    let usable = || rows().filter(|(_, e)| !e.next_hop.is_empty());
    page.gauge(
        "wayfinder_route_usable",
        "Whether the node has a path it can use to this destination.",
        rows().map(|(labels, e)| (labels, flag(!e.next_hop.is_empty()))),
    );
    page.gauge(
        "wayfinder_route_quality",
        "Transmission quality of the selected path, 0 to 255. Absent when no path is usable.",
        usable().map(|(labels, e)| (labels, e.tq)),
    );
    page.gauge(
        "wayfinder_route_paths",
        "Paths known to this destination, usable or not.",
        rows().map(|(labels, e)| (labels, e.paths.len())),
    );
    // On a series of its own, so a route that moves does not break the history
    // of the quality above.
    page.gauge(
        "wayfinder_route_info",
        "The next hop in use towards this destination. Always 1.",
        usable().map(|(labels, e)| (labels.with("next_hop", format_mac(&e.next_hop)), 1)),
    );
}

/// The node's latched alarm board.
fn render_alarms(page: &mut Page, alarms: &Alarms) {
    let rows = || {
        alarms.alarms.iter().map(|a| {
            let labels = Labels::new()
                .with(
                    "kind",
                    match AlarmKind::try_from(a.kind) {
                        Ok(kind) => enum_label(kind.as_str_name(), "ALARM_KIND_"),
                        // Numbered so that two conditions this build cannot name
                        // stay two series.
                        Err(_) => format!("unknown_{}", a.kind),
                    },
                )
                .with(
                    "severity",
                    match AlarmSeverity::try_from(a.severity) {
                        Ok(severity) => enum_label(severity.as_str_name(), "ALARM_SEVERITY_"),
                        Err(_) => format!("unknown_{}", a.severity),
                    },
                );
            let labels = match &a.subject {
                Some(Subject::NodeId(id)) => labels.with("node", format_mac(id)),
                Some(Subject::InterfaceIndex(idx)) => labels.interface("", *idx),
                // About the node being scraped, which the target already names.
                None => labels,
            };
            (labels, a)
        })
    };
    page.gauge(
        "wayfinder_alarm_active",
        "Whether the node is still asserting this condition. 0 means it happened and has stopped.",
        rows().map(|(labels, a)| (labels, flag(a.active))),
    );
    page.counter(
        "wayfinder_alarm_raises_total",
        "Observations folded into this condition.",
        rows().map(|(labels, a)| (labels, a.count)),
    );
    page.counter(
        "wayfinder_alarms_dropped_total",
        "Conditions the full alarm board refused or evicted.",
        [(Labels::new(), alarms.dropped)],
    );
}

/// This node's own credential, and what it knows of its peers'.
fn render_security(page: &mut Page, security: &GetSecurityStatusResponse) {
    page.gauge(
        "wayfinder_auth_enabled",
        "Whether the node authenticates the mesh.",
        [(Labels::new(), flag(security.auth_enabled))],
    );
    page.gauge(
        "wayfinder_self_revoked",
        "Whether this node has itself been revoked from the mesh.",
        [(Labels::new(), flag(security.self_revoked))],
    );
    page.gauge(
        "wayfinder_revocations",
        "Revocations the node holds.",
        [(Labels::new(), security.revocation_count)],
    );
    page.gauge(
        "wayfinder_certificate_expiry_timestamp_seconds",
        "When this node's certificate expires, in unix time. Absent when it holds none.",
        known_instant(security.cert_not_after).map(|at| (Labels::new(), at)),
    );
    page.gauge(
        "wayfinder_certificate_due_renewal",
        "Whether this node's certificate should be renewed now.",
        [(Labels::new(), flag(security.cert_due_renewal))],
    );
    page.counter(
        "wayfinder_certificate_renewal_requests_total",
        "Renewal requests sent over the mesh.",
        [(Labels::new(), security.renewal_requests_sent)],
    );
    page.counter(
        "wayfinder_certificate_renewal_replies_total",
        "Renewed certificates accepted over the mesh.",
        [(Labels::new(), security.renewal_replies_accepted)],
    );
    let peers = || {
        security
            .nodes
            .iter()
            .map(|n| (Labels::new().with("node", format_mac(&n.node_id)), n))
    };
    page.gauge(
        "wayfinder_peer_verified",
        "Whether the node holds a verified certificate for this peer.",
        peers().map(|(labels, n)| (labels, flag(n.verified))),
    );
    page.gauge(
        "wayfinder_peer_revoked",
        "Whether a revocation the node holds cancels this peer's credentials.",
        peers().map(|(labels, n)| (labels, flag(n.revoked))),
    );
    page.gauge(
        "wayfinder_peer_certificate_expiry_timestamp_seconds",
        "When this peer's certificate expires, in unix time. Absent when the node holds none.",
        peers().filter_map(|(labels, n)| Some((labels, known_instant(n.cert_not_after)?))),
    );
}

/// A bool as a sample value.
fn flag(value: bool) -> u8 {
    u8::from(value)
}

/// A unix instant, or `None` for the zero the wire uses to mean "there is none".
fn known_instant(unix_secs: u64) -> Option<u64> {
    (unix_secs != 0).then_some(unix_secs)
}

/// A protobuf enum value's name as a label: `ALARM_KIND_LINK_ERRORS` becomes
/// `link_errors`, the spelling the node's own log uses.
///
/// Derived rather than listed, so a kind added to the API needs nothing here.
fn enum_label(proto_name: &str, prefix: &str) -> String {
    proto_name
        .strip_prefix(prefix)
        .unwrap_or(proto_name)
        .to_ascii_lowercase()
}

/// A series' labels, already rendered as `name="value"` pairs.
#[derive(Debug, Default, Clone)]
struct Labels(String);

impl Labels {
    /// No labels.
    fn new() -> Self {
        Self::default()
    }

    /// Add a label. An empty value is left out: to Prometheus the two mean the
    /// same thing.
    fn with(mut self, name: &str, value: impl AsRef<str>) -> Self {
        let value = value.as_ref();
        if value.is_empty() {
            return self;
        }
        if !self.0.is_empty() {
            self.0.push(',');
        }
        self.0.push_str(name);
        self.0.push_str("=\"");
        for c in value.chars() {
            match c {
                '\\' => self.0.push_str("\\\\"),
                '"' => self.0.push_str("\\\""),
                '\n' => self.0.push_str("\\n"),
                c => self.0.push(c),
            }
        }
        self.0.push('"');
        self
    }

    /// Add an interface's name and index. Both, because a name is what an
    /// operator recognises, and only the index is certain to exist and to be
    /// unique.
    fn interface(self, name: &str, index: u32) -> Self {
        self.with("interface", name)
            .with("interface_index", index.to_string())
    }
}

/// The page being written.
#[derive(Debug, Default)]
struct Page(String);

impl Page {
    /// Write a family of values that go up and down.
    fn gauge<V: Display>(
        &mut self,
        name: &str,
        help: &str,
        samples: impl IntoIterator<Item = (Labels, V)>,
    ) {
        self.family(name, "gauge", help, samples);
    }

    /// Write a family of values that only climb until the node restarts. `name`
    /// must end in `_total`.
    fn counter<V: Display>(
        &mut self,
        name: &str,
        help: &str,
        samples: impl IntoIterator<Item = (Labels, V)>,
    ) {
        self.family(name, "counter", help, samples);
    }

    /// Write one family: its header, then its samples together, as the format
    /// requires. A family with no samples is left out. `help` is always a
    /// one-line literal of this module's, so it needs no escaping.
    fn family<V: Display>(
        &mut self,
        name: &str,
        kind: &str,
        help: &str,
        samples: impl IntoIterator<Item = (Labels, V)>,
    ) {
        let mut samples = samples.into_iter().peekable();
        if samples.peek().is_none() {
            return;
        }
        // Writing to a `String` cannot fail.
        let _ = write!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
        for (Labels(labels), value) in samples {
            let _ = if labels.is_empty() {
                writeln!(self.0, "{name} {value}")
            } else {
                writeln!(self.0, "{name}{{{labels}}} {value}")
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_protos::wayfinder::v1alpha::Alarm;
    use wayfinder_protos::wayfinder::v1alpha::BuildInfo;
    use wayfinder_protos::wayfinder::v1alpha::DeliveryCounters;
    use wayfinder_protos::wayfinder::v1alpha::DeliveryDestination;
    use wayfinder_protos::wayfinder::v1alpha::DeliveryFirstHop;
    use wayfinder_protos::wayfinder::v1alpha::DeliverySource;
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
                unverified_neighbor_count: 1,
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
                        tx_busy_drops: 4,
                        tx_failed_drops: 5,
                        tx_drop_ratio: 0.25,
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
            delivery: Some(DeliveryStatus {
                boot_epoch: Some(7),
                destinations: vec![DeliveryDestination {
                    destination: mac(3),
                    untracked_frames: 5,
                    first_hops: vec![
                        DeliveryFirstHop {
                            first_hop: mac(2),
                            sent: 40,
                            delivered: 30,
                            ratio: Some(51),
                            ..Default::default()
                        },
                        DeliveryFirstHop {
                            first_hop: mac(4),
                            sent: 3,
                            ..Default::default()
                        },
                    ],
                }],
                sources: vec![DeliverySource {
                    source: mac(9),
                    received: 12,
                    ..Default::default()
                }],
                counters: Some(DeliveryCounters {
                    reports_ahead: 6,
                    ..Default::default()
                }),
                ..Default::default()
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
            delivery: Some(DeliveryStatus::default()),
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
        assert_sample(&page, "wayfinder_unverified_neighbors 1");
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
        assert_sample(
            &page,
            r#"wayfinder_interface_transmit_drops_total{interface="lora0",interface_index="0",reason="busy"} 4"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_interface_transmit_drops_total{interface="lora0",interface_index="0",reason="failed"} 5"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_interface_transmit_drop_ratio{interface="lora0",interface_index="0"} 0.25"#,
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

    /// A ratio nothing has been judged for is left out: 0 would read as "all
    /// lost" and 1 as "all arrived".
    #[test]
    fn delivery_is_reported_per_destination_and_first_hop() {
        let page = render(Some(&full()));
        let hop =
            |n| format!(r#"{{destination="00:00:00:00:00:03",first_hop="00:00:00:00:00:0{n}"}}"#);
        assert_sample(&page, &format!("wayfinder_delivery_ratio{} 0.2", hop(2)));
        assert!(!page.contains(&format!("wayfinder_delivery_ratio{}", hop(4))));
        assert_sample(
            &page,
            &format!("wayfinder_delivery_sent_frames_total{} 40", hop(2)),
        );
        assert_sample(
            &page,
            &format!("wayfinder_delivery_confirmed_frames_total{} 30", hop(2)),
        );
        assert_sample(
            &page,
            r#"wayfinder_delivery_untracked_frames_total{destination="00:00:00:00:00:03"} 5"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_delivery_received_frames_total{source="00:00:00:00:00:09"} 12"#,
        );
        assert_sample(
            &page,
            r#"wayfinder_delivery_uncounted_total{reason="reports_ahead"} 6"#,
        );
        assert_sample(&page, "wayfinder_delivery_tracking 1");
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
