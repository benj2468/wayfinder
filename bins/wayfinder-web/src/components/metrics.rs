//! The Metrics tab: the node's own health and how hard it is working.
//!
//! Two kinds of number here, and the layout separates them deliberately. The
//! headline stats and the throughput trend are *here and now* — what the mesh is
//! doing at this moment. The occupancy figures are *headroom* — how close the
//! node is to a limit it will start dropping things at. An operator reads the
//! first continuously and the second when something is going wrong.

use leptos::prelude::*;
use wayfinder_protos::wayfinder::v1alpha::DeliveryStatus;
use wayfinder_protos::wayfinder::v1alpha::TableOccupancy;

use crate::components::chart::ThroughputChart;
use crate::components::dashboard::use_dashboard;
use crate::components::widgets::Empty;
use crate::components::widgets::Panel;
use crate::components::widgets::RowMore;
use crate::components::widgets::RowMoreHeader;
use crate::components::widgets::Stat;
use crate::format;

/// Render the Metrics tab.
#[component]
pub fn Metrics() -> impl IntoView {
    let dash = use_dashboard();

    let history = Signal::derive(move || dash.history.with(|h| h.throughput.clone()));

    view! {
        <div class="wf-stack">
            <Panel title="Node">
                {move || {
                    dash.snapshot
                        .with(|s| {
                            let Some(m) = s.as_ref().and_then(|s| s.metrics.as_ref()) else {
                                return view! { <Empty message="Waiting for the node…" /> }
                                    .into_any();
                            };
                            view! {
                                <div class="wf-stat-row">
                                    <Stat label="Uptime" value=format::uptime(m.uptime_secs) />
                                    <Stat
                                        label="Direct neighbours"
                                        value=m.neighbor_count.to_string()
                                        detail=format!(
                                            "{} not hearing us back",
                                            m.unverified_neighbor_count,
                                        )
                                    />
                                    <Stat
                                        label="Average link quality"
                                        value=format!(
                                            "{}%",
                                            format::tq_percent(m.tq_mean.round() as u32),
                                        )
                                        detail=format!(
                                            "worst {}% · best {}%",
                                            format::tq_percent(m.tq_min),
                                            format::tq_percent(m.tq_max),
                                        )
                                    />
                                    <Stat
                                        label="Alternate paths"
                                        value=format!("{:.1}", m.paths_mean)
                                        detail=format!("most {}", m.paths_max)
                                    />
                                </div>
                            }
                                .into_any()
                        })
                }}
            </Panel>

            <Panel title="Traffic" subtitle="node-wide, over the last few minutes">
                <ThroughputChart samples=history />
            </Panel>

            <div class="wf-grid">
                <Panel title="Per interface">
                    {move || {
                        let rows = dash
                            .snapshot
                            .with(|s| {
                                s.as_ref().map(|s| s.throughput.interfaces.clone())
                            })
                            .unwrap_or_default();
                        if rows.is_empty() {
                            return view! { <Empty message="No interface traffic reported." /> }
                                .into_any();
                        }
                        view! {
                            <div class="wf-table-scroll">
                                <table class="wf-table">
                                    <thead>
                                        <tr>
                                            <th>"Interface"</th>
                                            <th class="wf-num">"Received"</th>
                                            <th class="wf-num">"Sent"</th>
                                            <th class="wf-num">"Frames in"</th>
                                            <th class="wf-num">"Frames out"</th>
                                            <th class="wf-num">"Dropped"</th>
                                            <RowMoreHeader />
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {rows
                                            .into_iter()
                                            .map(|t| {
                                                view! {
                                                    <tr>
                                                        <td data-label="Interface">
                                                            {format::iface_label(&t.iface_name, t.iface_idx)}
                                                        </td>
                                                        <td class="wf-num" data-label="Received">
                                                            {format::rate(t.rx_bps)}
                                                        </td>
                                                        <td class="wf-num" data-label="Sent">
                                                            {format::rate(t.tx_bps)}
                                                        </td>
                                                        // Frame counts fold
                                                        // away behind the byte
                                                        // rates above them:
                                                        // they are the same
                                                        // traffic counted the
                                                        // other way, and it is
                                                        // the rate that says
                                                        // whether a link is
                                                        // busy.
                                                        <td
                                                            class="wf-num wf-cell-detail"
                                                            data-label="Frames in"
                                                        >
                                                            {format::fps(t.rx_fps)}
                                                        </td>
                                                        <td
                                                            class="wf-num wf-cell-detail"
                                                            data-label="Frames out"
                                                        >
                                                            {format::fps(t.tx_fps)}
                                                        </td>
                                                        <td class="wf-num" data-label="Dropped">
                                                            {format::tx_drops(
                                                                t.tx_busy_drops,
                                                                t.tx_failed_drops,
                                                                t.tx_drop_ratio,
                                                            )}
                                                        </td>
                                                        <RowMore />
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }
                            .into_any()
                    }}
                </Panel>

                <Panel title="Headroom" subtitle="how close to a limit">
                    {move || {
                        dash.snapshot
                            .with(|s| {
                                let Some(m) = s.as_ref().and_then(|s| s.metrics.as_ref()) else {
                                    return view! { <Empty message="Waiting for the node…" /> }
                                        .into_any();
                                };
                                view! {
                                    <Occupancy label="Known nodes" table=m.originators />
                                    <Occupancy
                                        label="Broadcast history"
                                        table=m.broadcast_dedup
                                    />
                                    <Occupancy
                                        label="Multicast groups joined"
                                        table=m.local_mcast_groups
                                    />
                                    <Occupancy
                                        label="Multicast listeners known"
                                        table=m.mcast_memberships
                                    />
                                    <Occupancy label="Certificates held" table=m.cert_store />
                                }
                                    .into_any()
                            })
                    }}
                </Panel>
            </div>

            <Panel title="Delivery" subtitle="how much of this node's own data arrived">
                {move || {
                    dash.snapshot
                        .with(|s| {
                            let Some(s) = s.as_ref() else {
                                return view! { <Empty message="Waiting for the node…" /> }
                                    .into_any();
                            };
                            let switched_on = s.link_features.entries.iter().any(|e| e.track_data);
                            view! { <Delivery status=s.delivery.clone() switched_on /> }.into_any()
                        })
                }}
            </Panel>
        </div>
    }
}

/// What became of the data this node sent, per destination and the neighbour it
/// was handed to, the worst first.
#[component]
fn Delivery(
    /// The node's delivery counts.
    status: DeliveryStatus,
    /// Whether any interface tracks deliveries. Decides only what an empty table
    /// tells the reader to do.
    switched_on: bool,
) -> impl IntoView {
    let mut rows: Vec<_> = status
        .destinations
        .into_iter()
        .flat_map(|dest| {
            dest.first_hops
                .into_iter()
                .map(move |hop| (format::id(&dest.destination), hop))
        })
        .collect();
    if rows.is_empty() {
        let message = if status.boot_epoch.is_none() {
            "This node does not track whether its data arrives."
        } else if switched_on {
            "No tracked traffic yet. This fills in once this node sends data to another."
        } else {
            "Tracking is off. Switch on “Track delivery” for an interface on the Links tab."
        };
        return view! { <Empty message=message /> }.into_any();
    }
    // Not measured yet sorts last: it is not a bad result.
    rows.sort_by_key(|(_, hop)| hop.ratio.unwrap_or(u32::MAX));

    view! {
        <p class="wf-note">
            "A lost confirmation counts as lost data, and the loss can be anywhere on the way, "
            "not only at the neighbour named."
        </p>
        {status
            .seqnos_exhausted
            .then(|| {
                view! {
                    <p class="wf-note wf-status-mixed">
                        "Data to some destinations is not tracked until this node restarts."
                    </p>
                }
            })}
        <div class="wf-table-scroll">
            <table class="wf-table">
                <thead>
                    <tr>
                        <th>"Destination"</th>
                        <th>"Sent through"</th>
                        <th class="wf-num">"Arrived"</th>
                        <th class="wf-num">"Measured"</th>
                        <th class="wf-num">"Frames sent"</th>
                        <th class="wf-num">"Confirmed"</th>
                        <RowMoreHeader />
                    </tr>
                </thead>
                <tbody>
                    {rows
                        .into_iter()
                        .map(|(destination, hop)| {
                            let unknown = || "—".to_string();
                            view! {
                                <tr>
                                    <td class="wf-mono" data-label="Destination">
                                        {destination}
                                    </td>
                                    <td class="wf-mono" data-label="Sent through">
                                        {format::id(&hop.first_hop)}
                                    </td>
                                    <td class="wf-num" data-label="Arrived">
                                        {hop
                                            .ratio
                                            .map_or_else(
                                                unknown,
                                                |r| format!("{}%", format::tq_percent(r)),
                                            )}
                                    </td>
                                    // Kept in view, not folded: the share drifts
                                    // back towards 100% while nothing is measured,
                                    // so an old one must not pass for a good one.
                                    <td class="wf-num" data-label="Measured">
                                        {hop
                                            .ratio_age_ms
                                            .map_or_else(
                                                unknown,
                                                |ms| format::alarm_age(ms, 0),
                                            )}
                                    </td>
                                    <td class="wf-num wf-cell-detail" data-label="Frames sent">
                                        {hop.sent.to_string()}
                                    </td>
                                    <td class="wf-num wf-cell-detail" data-label="Confirmed">
                                        {hop.delivered.to_string()}
                                    </td>
                                    <RowMore />
                                </tr>
                            }
                        })
                        .collect_view()}
                </tbody>
            </table>
        </div>
    }
    .into_any()
}

/// One `used / capacity` row with a fill bar.
///
/// The bar is what makes this scannable: an operator is looking for the one row
/// that is nearly full, and finding it by reading five pairs of numbers is
/// exactly the work a dashboard should be doing for them.
#[component]
fn Occupancy(
    /// What the table holds, in plain language.
    #[prop(into)]
    label: String,
    /// The occupancy figures, absent when the node did not report them.
    table: Option<TableOccupancy>,
) -> impl IntoView {
    let Some(table) = table else {
        return view! {
            <div class="wf-field">
                <span class="wf-field-label">{label}</span>
                <span class="wf-field-value">"—"</span>
            </div>
        }
        .into_any();
    };

    // A zero capacity means the node reported no such table (auth disabled, say),
    // not a full one — it has to read as empty rather than as 100%.
    let percent = (table.used * 100).checked_div(table.capacity).unwrap_or(0);
    // Inverted against the link-quality bar on purpose: there, full is good;
    // here, full means the next entry gets dropped.
    let band = if percent >= 90 {
        "wf-bar-fill wf-bar-poor"
    } else if percent >= 70 {
        "wf-bar-fill wf-bar-fair"
    } else {
        "wf-bar-fill wf-bar-good"
    };

    view! {
        <div class="wf-occupancy">
            <span class="wf-field-label">{label}</span>
            <div class="wf-bar-wrap">
                <div class="wf-bar">
                    <div class=band style=format!("width:{}%", percent.min(100)) />
                </div>
                <span class="wf-bar-text wf-mono">
                    {format!("{} / {}", table.used, table.capacity)}
                </span>
            </div>
        </div>
    }
    .into_any()
}
