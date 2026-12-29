//! Display helpers shared by the tab components.
//!
//! Every value the dashboard renders is formatted here rather than inline in a
//! `view!` macro, for two reasons. A macro body cannot be unit tested, and these
//! are exactly the conversions worth testing — an off-by-one in a percentage or
//! a unit scale is invisible in review and obvious to whoever is staring at the
//! number at 3am.
//!
//! Semantics deliberately match `wayfinder-tui`'s (`ui.rs`'s `fmt_*` helpers and
//! `app::format_id`). The two dashboards are read against each other when
//! something looks wrong, so `42s` in one has to mean `42s` in the other.

use wayfinder_protos::wayfinder::v1alpha::Alarm;
use wayfinder_protos::wayfinder::v1alpha::AlarmKind;
use wayfinder_protos::wayfinder::v1alpha::AlarmSeverity;
use wayfinder_protos::wayfinder::v1alpha::Alarms;
use wayfinder_protos::wayfinder::v1alpha::FirmwareAttemptOutcome;
use wayfinder_protos::wayfinder::v1alpha::FirmwareImageState;
use wayfinder_protos::wayfinder::v1alpha::LinkFeaturesEntry;
use wayfinder_protos::wayfinder::v1alpha::LogLevel;
use wayfinder_protos::wayfinder::v1alpha::alarm::Subject as AlarmSubject;

/// Format an opaque mesh identifier for display.
///
/// Six-byte identifiers render as colon-delimited MACs; any other length falls
/// back to space-free hex, so a 1-byte LoRa short address and an unexpected
/// length both stay readable rather than being punctuated as something they are
/// not. An empty identifier renders as an em dash.
pub fn id(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "—".to_string();
    }
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() == 6 {
        hex.join(":")
    } else {
        hex.concat()
    }
}

/// Render an uptime in seconds as a compact `d h m s` string, dropping leading
/// zero units so a fresh node reads as `42s` and a long-lived one as `3d 4h`.
pub fn uptime(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// Render a bytes-per-second rate, scaling through B/s, KiB/s and MiB/s so both
/// a near-idle LoRa link and a busy Ethernet-carried link read clearly.
pub fn rate(bps: f64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bps < KIB {
        format!("{bps:.0} B/s")
    } else if bps < MIB {
        format!("{:.1} KiB/s", bps / KIB)
    } else {
        format!("{:.2} MiB/s", bps / MIB)
    }
}

/// Render a frames-per-second rate with adaptive precision: whole numbers once
/// past 10 fps, one decimal below that so slow links don't read as a flat 0.
pub fn fps(fps: f64) -> String {
    if fps >= 10.0 {
        format!("{fps:.0}/s")
    } else {
        format!("{fps:.1}/s")
    }
}

/// Render the frames a link did not send: how many, why, and the share of recent
/// ones when it is still happening. The reasons are spelled out because they
/// call for different fixes: less to send, or a link to repair.
pub fn tx_drops(busy: u32, failed: u32, ratio: f64) -> String {
    let counts = match (busy, failed) {
        (0, 0) => return "none".into(),
        (busy, 0) => format!("{busy} busy"),
        (0, failed) => format!("{failed} failed"),
        (busy, failed) => format!("{busy} busy, {failed} failed"),
    };
    if ratio >= 0.005 {
        format!("{counts} ({:.0}% now)", ratio * 100.0)
    } else {
        counts
    }
}

/// Render a millisecond interval compactly: sub-second values in `ms`,
/// everything else in seconds with one decimal.
pub fn interval(ms: u32) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", f64::from(ms) / 1000.0)
    }
}

/// Convert a BATMAN transmission quality (0..=255) to a percentage.
///
/// The dashboard leads with this and keeps the raw TQ as secondary detail: "94%"
/// means something to a reader who has never heard of TQ, which is the whole
/// reason this dashboard exists. Input above the documented range is clamped —
/// the field is a `uint32` on the wire, so a malformed peer must not be able to
/// produce a percentage over 100.
pub fn tq_percent(tq: u32) -> u32 {
    tq.min(255) * 100 / 255
}

/// Render a unix timestamp as a UTC date and time.
///
/// Zero means "not set" throughout this API (an unverified node has no expiry),
/// and renders as an em dash rather than as 1970 — a date from the Unix epoch in
/// a certificate-expiry column reads as a real, alarming value.
///
/// UTC rather than local time, and computed here rather than in the browser:
/// nodes stamp in UTC, an operator comparing a dashboard against a node's own
/// logs should not have to apply an offset in their head, and a pure function is
/// testable where a `Date` call is not.
pub fn timestamp(unix_secs: u64) -> String {
    if unix_secs == 0 {
        return "—".to_string();
    }
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let (hh, mm) = (secs_of_day / 3600, secs_of_day % 3600 / 60);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

/// A UTC instant as the compact stamp a *filename* carries: `YYYYMMDD-HHMM`.
///
/// The counterpart to [`timestamp`], for the one place a date has to survive a
/// filesystem rather than be read on a page: the `.wfauth` credential file the
/// Provider tab hands out. No colons — Windows refuses them in a filename — and
/// no spaces, so the name survives being pasted into a shell without quoting.
/// Sortable, which is what makes a folder of expiring credentials legible.
///
/// Zero is `unknown` rather than the em dash [`timestamp`] uses: a filename
/// needs characters a filesystem accepts, and a credential with no expiry is
/// not something this crate can produce anyway.
pub fn filename_stamp(unix_secs: u64) -> String {
    if unix_secs == 0 {
        return "unknown".to_string();
    }
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let (hh, mm) = (secs_of_day / 3600, secs_of_day % 3600 / 60);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}")
}

/// Convert days since the Unix epoch to a civil (year, month, day).
///
/// Howard Hinnant's `civil_from_days`, which is exact over the whole range and
/// needs no calendar tables — cheaper than taking a date-time dependency into
/// the wasm bundle for one column.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Convert a civil (year, month, day) to days since the Unix epoch.
///
/// Howard Hinnant's `days_from_civil`, the exact inverse of
/// [`civil_from_days`]. Same reasoning: one arithmetic function rather than a
/// calendar crate in the wasm bundle.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The Unix instant a `YYYY-MM-DD` date *ends* at: midnight UTC on the day
/// after it. `None` if `date` is not a real date in that exact form.
///
/// Ending rather than starting because of what the caller is choosing. An
/// operator picking an expiry date means "through that day" — a certificate
/// that stopped working at midnight on the morning of the date they typed
/// would be off by a day in the direction that strands a device, and picking
/// *today* would yield no lifetime at all.
///
/// `None` also for a date that ends at or before the epoch — see the comment
/// on that check.
///
/// Only the zero-padded form is accepted, which is what an `<input type=date>`
/// produces. Guessing at anything looser would mean guessing at what an
/// ambiguous date meant, and this one decides when a node stops being a member.
pub fn unix_end_of_day(date: &str) -> Option<u64> {
    let (y, rest) = date.split_once('-')?;
    let (m, d) = rest.split_once('-')?;
    if (y.len(), m.len(), d.len()) != (4, 2, 2) {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // The only check that catches a day past the end of its month, and it
    // catches every one: a date that normalises to some *other* date was never
    // the date it was written as.
    if civil_from_days(days) != (y, m, d) {
        return None;
    }
    // A date before the epoch has no unsigned instant to name, and the one
    // that ends exactly *at* the epoch is refused with it: zero is this
    // module's "no time known" (see [`timestamp`]), and handing a caller a
    // sentinel dressed as an answer is how it gets treated as one.
    u64::try_from((days + 1) * 86_400)
        .ok()
        .filter(|end| *end > 0)
}

/// Abbreviate a public key to its leading bytes.
///
/// A 32-byte key is 64 hex characters — too long to scan and too long to lay out
/// beside a MAC. The leading bytes are enough for an operator to match a request
/// against a key they were given out of band, which is the actual task.
pub fn key(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "—".to_string();
    }
    let head: String = bytes.iter().take(4).map(|b| format!("{b:02x}")).collect();
    if bytes.len() > 4 {
        format!("{head}…")
    } else {
        head
    }
}

/// Render bytes as unabbreviated lowercase hex.
///
/// The counterpart to [`key`], for the other job a key has: [`key`] abbreviates
/// one for a human to *recognise*, this renders one for a human to *carry* —
/// into another node's "provider key" field, where all 32 bytes have to arrive
/// or the handshake fails. Never truncates, for that reason.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Render a record's uptime as a right-aligned seconds stamp.
///
/// Right-aligned so the seconds column stays put as a node's uptime grows, and
/// in uptime rather than wall-clock because a board has no RTC — this is what
/// correlates with the mesh's own timers, and it matches what the TUI shows.
pub fn log_uptime(uptime_ms: u64) -> String {
    format!("{:>10.3}s", uptime_ms as f64 / 1000.0)
}

/// Render a duration in seconds using the largest unit it divides exactly by.
///
/// For a certificate lifetime, which an operator thinks of as "a day" or "an
/// hour" rather than as 86400. Deliberately exact: a value that is not a whole
/// number of the larger unit keeps its seconds rather than being rounded, since
/// this is a security setting and showing 90000 back as "1 day" would misstate
/// how long a certificate an operator is about to issue stays valid.
pub fn duration_secs(secs: u64) -> String {
    /// Pluralize `unit` for `n`, since every unit here is regular.
    fn plural(n: u64, unit: &str) -> String {
        if n == 1 {
            format!("{n} {unit}")
        } else {
            format!("{n} {unit}s")
        }
    }
    if secs > 0 && secs.is_multiple_of(86_400) {
        plural(secs / 86_400, "day")
    } else if secs > 0 && secs.is_multiple_of(3_600) {
        plural(secs / 3_600, "hour")
    } else if secs > 0 && secs.is_multiple_of(60) {
        plural(secs / 60, "minute")
    } else {
        plural(secs, "second")
    }
}

/// How a node's alarm board reads at a glance.
///
/// Computed once, in one place, because the header and the card behind it must
/// not be able to disagree about what is wrong — and because the arithmetic
/// ("firing" is not the same as "on the board") is exactly the kind that gets
/// written differently the second time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BoardSummary {
    /// Conditions the node is still asserting.
    pub firing: usize,
    /// Conditions it holds that have gone quiet: they happened, and stopped.
    pub quiet: usize,
    /// The worst severity among the firing ones, or `None` when none are.
    pub worst: Option<AlarmSeverity>,
}

impl BoardSummary {
    /// Whether the node is reporting nothing wrong right now.
    ///
    /// True with quiet rows still on the board: they are history, not a current
    /// condition, and conflating the two would mean a node could never report
    /// itself well again after one bad minute.
    pub fn all_clear(&self) -> bool {
        self.firing == 0
    }
}

/// Read a board into a [`BoardSummary`].
pub fn summarize_board(board: &Alarms) -> BoardSummary {
    let firing = board.alarms.iter().filter(|a| a.active).count();
    BoardSummary {
        firing,
        quiet: board.alarms.len() - firing,
        worst: board
            .alarms
            .iter()
            .filter(|a| a.active)
            .filter_map(|a| AlarmSeverity::try_from(a.severity).ok())
            .max_by_key(|s| *s as i32),
    }
}

/// The sentence the header shows: what the node believes about itself, stated
/// positively when there is nothing wrong.
///
/// "All systems normal" rather than an absent badge, because those are
/// different claims. A dashboard that only speaks up when something breaks
/// cannot be distinguished from one that has stopped checking, and the second
/// is the failure an operator most needs to notice.
pub fn board_headline(summary: BoardSummary) -> String {
    if summary.all_clear() {
        return "All systems normal".to_string();
    }
    if summary.firing == 1 {
        "1 alarm".to_string()
    } else {
        format!("{} alarms", summary.firing)
    }
}

/// A condition's name in plain language, leading with what happened rather than
/// with the node's identifier for it.
pub fn alarm_title(kind: i32) -> &'static str {
    match AlarmKind::try_from(kind) {
        Ok(AlarmKind::UnauthenticatedTraffic) => "Unauthenticated traffic",
        Ok(AlarmKind::TrafficFlood) => "Traffic flood",
        Ok(AlarmKind::ManagementAuthFailures) => "Management logins refused",
        Ok(AlarmKind::OgmReplay) => "Replayed route advertisement",
        Ok(AlarmKind::RevokedPeer) => "Revoked peer still talking",
        Ok(AlarmKind::LinkErrors) => "Link errors",
        Ok(AlarmKind::TableSaturation) => "A table is full",
        Ok(AlarmKind::ClockUnsynchronized) => "The system clock is not synchronized",
        Ok(AlarmKind::SelfRevoked) => "This node has been revoked from the mesh",
        Ok(AlarmKind::IdentityConflict) => "Two keys are claiming one address",
        Ok(AlarmKind::CertExpiring) => "This node's certificate is expiring soon",
        Ok(AlarmKind::CertifiedAddressMismatch) => {
            "This node's certificate does not match its address"
        }
        Ok(AlarmKind::CertNotDurable) => "This node's renewed certificate is not saved",
        Ok(AlarmKind::RevocationNotDurable) => "Revocations are not being saved",
        Ok(AlarmKind::MisissuedCertificate) => "The authority issued an unusable certificate",
        Ok(AlarmKind::DataNotDelivered) => "Data sent through a neighbour is not arriving",
        Ok(AlarmKind::DeliveryEpochLost) => "This node cannot track whether its data arrives",
        Ok(AlarmKind::Overloaded) => "Too much to send: messages are being dropped",
        Ok(AlarmKind::RevocationForgotten) => {
            "Too many removed devices to remember: one of them could rejoin"
        }
        Ok(AlarmKind::NextHopNotDelivering) => "A neighbour is not receiving what is sent to it",
        // A node newer than this build, holding a condition it has no name for.
        // Named as unrecognised rather than hidden: a dashboard that silently
        // dropped the alarms it did not understand would report a node under
        // attack as healthy.
        //
        // Not `_`, so that a kind added to the API fails to compile here until
        // it has a title.
        Ok(AlarmKind::Unspecified) | Err(_) => "Unrecognised condition",
    }
}

/// The node's own identifier for a condition, for the operator who is going to
/// grep the logs for it next.
///
/// The jargon half of "plain language leads, jargon follows": [`alarm_title`]
/// says what happened, this says what to search for, and it is the same string
/// the node writes into its own log record.
pub fn alarm_code(kind: i32) -> &'static str {
    match AlarmKind::try_from(kind) {
        Ok(AlarmKind::UnauthenticatedTraffic) => "unauthenticated_traffic",
        Ok(AlarmKind::TrafficFlood) => "traffic_flood",
        Ok(AlarmKind::ManagementAuthFailures) => "management_auth_failures",
        Ok(AlarmKind::OgmReplay) => "ogm_replay",
        Ok(AlarmKind::RevokedPeer) => "revoked_peer",
        Ok(AlarmKind::LinkErrors) => "link_errors",
        Ok(AlarmKind::TableSaturation) => "table_saturation",
        Ok(AlarmKind::ClockUnsynchronized) => "clock_unsynchronized",
        Ok(AlarmKind::SelfRevoked) => "self_revoked",
        Ok(AlarmKind::IdentityConflict) => "identity_conflict",
        Ok(AlarmKind::CertExpiring) => "cert_expiring",
        Ok(AlarmKind::CertifiedAddressMismatch) => "certified_address_mismatch",
        Ok(AlarmKind::CertNotDurable) => "cert_not_durable",
        Ok(AlarmKind::RevocationNotDurable) => "revocation_not_durable",
        Ok(AlarmKind::MisissuedCertificate) => "misissued_certificate",
        Ok(AlarmKind::DataNotDelivered) => "data_not_delivered",
        Ok(AlarmKind::DeliveryEpochLost) => "delivery_epoch_lost",
        Ok(AlarmKind::Overloaded) => "overloaded",
        Ok(AlarmKind::RevocationForgotten) => "revocation_forgotten",
        Ok(AlarmKind::NextHopNotDelivering) => "next_hop_not_delivering",
        Ok(AlarmKind::Unspecified) | Err(_) => "unknown",
    }
}

/// How bad a condition is, as a word.
pub fn alarm_severity(severity: i32) -> &'static str {
    match AlarmSeverity::try_from(severity) {
        Ok(AlarmSeverity::Critical) => "Critical",
        Ok(AlarmSeverity::Warning) => "Warning",
        // "Notice", not "Info": the row is on an alarm board, and every word on
        // it should read as something that happened.
        Ok(AlarmSeverity::Info) => "Notice",
        _ => "Unknown",
    }
}

/// The CSS modifier a severity is styled through, so colour is chosen in one
/// place rather than inside a `view!` where it cannot be tested.
pub fn alarm_severity_class(severity: i32) -> &'static str {
    match AlarmSeverity::try_from(severity) {
        Ok(AlarmSeverity::Critical) => "wf-sev-critical",
        Ok(AlarmSeverity::Warning) => "wf-sev-warning",
        Ok(AlarmSeverity::Info) => "wf-sev-info",
        _ => "wf-sev-unknown",
    }
}

/// Who or what an alarm is about, in the vocabulary the rest of the dashboard
/// uses for the same things.
pub fn alarm_subject(alarm: &Alarm) -> String {
    match &alarm.subject {
        Some(AlarmSubject::NodeId(bytes)) => id(bytes),
        Some(AlarmSubject::InterfaceIndex(idx)) => format!("interface {idx}"),
        // A condition with no subject is about the node itself. Named, not left
        // blank: an empty cell reads as a missing value rather than as a fact.
        None => "this node".to_string(),
    }
}

/// How long ago a condition was last observed.
///
/// Both instants come out of the same snapshot — the node's uptime clock — so
/// this needs no clock of the browser's and cannot disagree with the node about
/// what "now" is. That matters more here than elsewhere: a board has no RTC,
/// and the browser's wall clock has no relationship to it at all.
pub fn alarm_age(now_ms: u64, then_ms: u64) -> String {
    let secs = now_ms.saturating_sub(then_ms) / 1000;
    match secs {
        0..=2 => "just now".to_string(),
        s if s < 60 => format!("{s}s ago"),
        s if s < 3_600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3_600),
        s => format!("{}d ago", s / 86_400),
    }
}

/// The aggregate state of one interface's four participation gates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GateStatus {
    /// All four gates are open: the link participates fully.
    On,
    /// All four gates are closed: the link carries nothing.
    Off,
    /// Some open, some closed — a deliberately asymmetric link (e.g. one that
    /// listens but does not transmit), or a half-applied change.
    Mixed,
}

impl GateStatus {
    /// Short label for the status column.
    pub fn label(self) -> &'static str {
        match self {
            GateStatus::On => "on",
            GateStatus::Off => "off",
            GateStatus::Mixed => "mixed",
        }
    }

    /// CSS class carrying this status's colour. Distinct per variant so the
    /// stylesheet colours them independently.
    pub fn css_class(self) -> &'static str {
        match self {
            GateStatus::On => "wf-status-on",
            GateStatus::Off => "wf-status-off",
            GateStatus::Mixed => "wf-status-mixed",
        }
    }
}

/// Derive the aggregate [`GateStatus`] of one interface's participation gates.
pub fn gate_status(e: &LinkFeaturesEntry) -> GateStatus {
    match (e.tx_ogm, e.rx_ogm, e.tx_data, e.rx_data) {
        (true, true, true, true) => GateStatus::On,
        (false, false, false, false) => GateStatus::Off,
        _ => GateStatus::Mixed,
    }
}

/// Name a log level for display.
///
/// Takes the raw `i32` the wire carries rather than a [`LogLevel`], because a
/// newer node can send a discriminant this build has no name for; that renders
/// as `?` rather than panicking or silently reading as `ERROR`. The proto3
/// zero value is treated the same way — a node never emits it, so seeing one
/// means something upstream is wrong and should look wrong.
pub fn level_label(level: i32) -> &'static str {
    match LogLevel::try_from(level) {
        Ok(LogLevel::Error) => "ERROR",
        Ok(LogLevel::Warn) => "WARN",
        Ok(LogLevel::Info) => "INFO",
        Ok(LogLevel::Debug) => "DEBUG",
        Ok(LogLevel::Trace) => "TRACE",
        Ok(LogLevel::Unspecified) | Err(_) => "?",
    }
}

/// CSS class colouring a log record by level.
///
/// Warm for the things that need acting on and cold for the routine, so the
/// shape of a screenful reads before any of the words do — the same reasoning
/// as the TUI's `level_style`.
pub fn level_class(level: i32) -> &'static str {
    match LogLevel::try_from(level) {
        Ok(LogLevel::Error) => "wf-level-error",
        Ok(LogLevel::Warn) => "wf-level-warn",
        Ok(LogLevel::Info) => "wf-level-info",
        Ok(LogLevel::Debug) => "wf-level-debug",
        _ => "wf-level-trace",
    }
}

/// How an interface is labelled in the dashboard: its configured name when the
/// node reported one, else `#idx`. Interfaces are still *addressed* by index
/// over the management API — the name is display metadata — so the fallback
/// keeps an unnamed interface identifiable rather than blank.
pub fn iface_label(iface_name: &str, iface_idx: u32) -> String {
    if iface_name.is_empty() {
        format!("#{iface_idx}")
    } else {
        iface_name.to_string()
    }
}

/// What a session revocation did, for the operator who asked for it.
///
/// Zero gets its own sentence rather than "revoked 0 sessions". It is an
/// ordinary outcome — the account had not signed in, or its sessions were
/// already revoked or expired — and phrasing it as a count reads as a failure
/// that needs chasing.
pub fn sessions_revoked(username: &str, revoked: u32) -> String {
    match revoked {
        0 => format!("{username} had no active sessions to revoke."),
        1 => format!("Revoked 1 session for {username}."),
        n => format!("Revoked {n} sessions for {username}."),
    }
}

/// One line naming a firmware build: version, commit, and a note when the tree
/// it was built from had uncommitted changes.
///
/// A modified tree is said aloud because such an image cannot be rebuilt from
/// its commit, which is what an operator reaching for "what exactly is this
/// node running?" needs to know.
pub fn firmware_build(version: &str, commit: &str, dirty: bool) -> String {
    let mut line = version.to_string();
    if !commit.is_empty() {
        line.push_str(&format!(" ({commit})"));
    }
    if dirty {
        line.push_str(", built from a modified tree");
    }
    line
}

/// The running image's state, as the headline word.
///
/// Probation is shouted: it is the one state an operator has to act on, since
/// a reset before the image confirms itself undoes the update. `state` is a
/// `FirmwareImageState` as the wire carries it; anything unrecognised is
/// "Unknown" rather than a guess.
pub fn firmware_state(state: i32) -> &'static str {
    match FirmwareImageState::try_from(state) {
        Ok(FirmwareImageState::Confirmed) => "Confirmed",
        Ok(FirmwareImageState::Probation) => "ON PROBATION",
        _ => "Unknown",
    }
}

/// Whether `state` (a `FirmwareImageState` as the wire carries it) is a build
/// still on trial.
pub fn firmware_on_probation(state: i32) -> bool {
    FirmwareImageState::try_from(state) == Ok(FirmwareImageState::Probation)
}

/// What the image state means, for the line beneath its headline. Empty when
/// there is nothing to explain.
pub fn firmware_state_note(state: i32) -> &'static str {
    if firmware_on_probation(state) {
        "This build has not yet confirmed itself. A reset before it does reverts to the \
         previous image."
    } else {
        ""
    }
}

/// Whether `outcome` (a `FirmwareAttemptOutcome` as the wire carries it) is a
/// failed update: one that was reverted or rejected, which an operator should
/// notice rather than skim past.
pub fn firmware_attempt_failed(outcome: i32) -> bool {
    matches!(
        FirmwareAttemptOutcome::try_from(outcome),
        Ok(FirmwareAttemptOutcome::Reverted | FirmwareAttemptOutcome::Rejected)
    )
}

/// How the most recent update attempt ended, in a sentence.
///
/// `outcome` is a `FirmwareAttemptOutcome` as the wire carries it, and
/// `rejection` the node's own reason, used only for a rejection.
pub fn firmware_attempt(outcome: i32, rejection: &str) -> String {
    match FirmwareAttemptOutcome::try_from(outcome) {
        Ok(FirmwareAttemptOutcome::Activated) => {
            "Activated: the new image booted and confirmed itself".to_string()
        }
        Ok(FirmwareAttemptOutcome::Reverted) => {
            "REVERTED: the new image reset before confirming itself, and the previous \
             image was restored"
                .to_string()
        }
        Ok(FirmwareAttemptOutcome::Rejected) if rejection.is_empty() => "Rejected".to_string(),
        Ok(FirmwareAttemptOutcome::Rejected) => format!("Rejected: {rejection}"),
        _ => "None since the node last booted a confirmed image".to_string(),
    }
}

/// A whole percent of `total` that `done` is, held to 0..=100.
///
/// Zero for an empty total rather than a divide by zero, and widened to `u64`
/// so a count near `u32::MAX` cannot overflow the multiplication.
pub fn firmware_percent(done: u32, total: u32) -> u32 {
    if total == 0 {
        return 0;
    }
    let percent = u64::from(done) * 100 / u64::from(total);
    u32::try_from(percent.min(100)).unwrap_or(100)
}

/// A byte count in binary units, as the node's flash slot is sized.
pub fn firmware_bytes(bytes: u32) -> String {
    const KIB: f64 = 1024.0;
    let value = f64::from(bytes);
    if value < KIB {
        format!("{bytes} B")
    } else if value < KIB * KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{:.1} MiB", value / (KIB * KIB))
    }
}

/// How much of the staged image the node holds: progress until it is whole,
/// then whether it is armed.
pub fn firmware_staged(staged_len: u32, image_len: u32, armed: bool) -> String {
    if staged_len < image_len {
        return format!(
            "{} of {} staged ({}%)",
            firmware_bytes(staged_len),
            firmware_bytes(image_len),
            firmware_percent(staged_len, image_len)
        );
    }
    if armed {
        "Verified and armed: the next reset boots it".to_string()
    } else {
        "Fully staged, not yet armed".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_say_why_and_whether_they_continue() {
        assert_eq!(tx_drops(0, 0, 0.0), "none");
        assert_eq!(tx_drops(3, 0, 0.0), "3 busy");
        assert_eq!(tx_drops(0, 2, 0.5), "2 failed (50% now)");
        assert_eq!(tx_drops(3, 2, 0.004), "3 busy, 2 failed");
    }

    /// A `LinkFeaturesEntry` with all four gates set as given.
    fn entry(tx_ogm: bool, rx_ogm: bool, tx_data: bool, rx_data: bool) -> LinkFeaturesEntry {
        LinkFeaturesEntry {
            iface_idx: 0,
            tx_ogm,
            rx_ogm,
            tx_data,
            rx_data,
            track_data: false,
            tx_keepalive_interval_ms: None,
            iface_name: String::new(),
        }
    }

    /// The running build reads as one line, and a modified tree is said aloud:
    /// an image nobody can rebuild from a commit is one an operator should know
    /// about before trusting it.
    #[test]
    fn firmware_build_names_version_and_commit_and_flags_a_modified_tree() {
        assert_eq!(firmware_build("v1.2.3", "abc123", false), "v1.2.3 (abc123)");
        assert_eq!(
            firmware_build("v1.2.3", "abc123", true),
            "v1.2.3 (abc123), built from a modified tree"
        );
        assert_eq!(firmware_build("v1.2.3", "", false), "v1.2.3");
    }

    /// Probation is shouted and explained; confirmed is plain. A value the
    /// dashboard does not know is not guessed at.
    #[test]
    fn firmware_state_shouts_probation_and_explains_it() {
        use wayfinder_protos::wayfinder::v1alpha::FirmwareImageState as State;
        assert_eq!(firmware_state(State::Confirmed as i32), "Confirmed");
        assert_eq!(firmware_state(State::Probation as i32), "ON PROBATION");
        assert_eq!(firmware_state(State::Unspecified as i32), "Unknown");
        assert_eq!(firmware_state(77), "Unknown");
        assert!(
            firmware_state_note(State::Probation as i32).contains("reverts to the previous image")
        );
        assert!(firmware_state_note(State::Confirmed as i32).is_empty());
    }

    /// Each way an attempt can end has its own plain sentence, and a rejection
    /// carries the node's own reason.
    #[test]
    fn firmware_attempt_says_how_the_last_update_ended() {
        use wayfinder_protos::wayfinder::v1alpha::FirmwareAttemptOutcome as Outcome;
        let attempt = |outcome: Outcome, why: &str| firmware_attempt(outcome as i32, why);
        assert!(attempt(Outcome::Unspecified, "").starts_with("None"));
        assert!(attempt(Outcome::Activated, "").starts_with("Activated"));
        assert!(attempt(Outcome::Reverted, "").starts_with("REVERTED"));
        assert_eq!(
            attempt(Outcome::Rejected, "bad signature"),
            "Rejected: bad signature"
        );
        assert_eq!(attempt(Outcome::Rejected, ""), "Rejected");
    }

    /// Progress is a whole percent, never past 100 and never a divide by zero.
    #[test]
    fn firmware_percent_is_bounded() {
        assert_eq!(firmware_percent(0, 1000), 0);
        assert_eq!(firmware_percent(500, 1000), 50);
        assert_eq!(firmware_percent(999, 1000), 99);
        assert_eq!(firmware_percent(1000, 1000), 100);
        assert_eq!(firmware_percent(2000, 1000), 100);
        assert_eq!(firmware_percent(5, 0), 0);
        // No overflow at the top of the `u32` range.
        assert_eq!(firmware_percent(u32::MAX, u32::MAX), 100);
    }

    /// Byte counts use binary units, the way the node's slot is sized.
    #[test]
    fn firmware_bytes_picks_a_unit() {
        assert_eq!(firmware_bytes(512), "512 B");
        assert_eq!(firmware_bytes(2048), "2.0 KiB");
        assert_eq!(firmware_bytes(1_572_864), "1.5 MiB");
    }

    /// What is staged reads as progress until it is whole, then as armed.
    #[test]
    fn firmware_staged_reports_progress_then_armed() {
        assert_eq!(
            firmware_staged(2048, 4096, false),
            "2.0 KiB of 4.0 KiB staged (50%)"
        );
        assert_eq!(
            firmware_staged(4096, 4096, false),
            "Fully staged, not yet armed"
        );
        assert_eq!(
            firmware_staged(4096, 4096, true),
            "Verified and armed: the next reset boots it"
        );
    }

    /// A named interface is labelled by its name; an unnamed one falls back to
    /// a `#`-prefixed index so the cell is never blank.
    #[test]
    fn iface_label_prefers_the_name_and_falls_back_to_the_index() {
        assert_eq!(iface_label("lora-roof", 3), "lora-roof");
        assert_eq!(iface_label("", 3), "#3");
    }

    #[test]
    fn id_renders_six_bytes_as_a_colon_delimited_mac() {
        assert_eq!(id(&[0x02, 0, 0, 0, 0, 0x01]), "02:00:00:00:00:01");
    }

    #[test]
    fn id_renders_other_lengths_as_bare_hex() {
        // A 1-byte LoRa short address, and an unexpected length: both must stay
        // readable rather than being punctuated as if they were MACs.
        assert_eq!(id(&[0x07]), "07");
        assert_eq!(id(&[0xde, 0xad, 0xbe]), "deadbe");
    }

    #[test]
    fn id_renders_empty_as_a_dash() {
        assert_eq!(id(&[]), "—");
    }

    #[test]
    fn uptime_drops_leading_zero_units() {
        assert_eq!(uptime(42), "42s");
        assert_eq!(uptime(90), "1m 30s");
        assert_eq!(uptime(7384), "2h 3m 4s");
        assert_eq!(uptime(273_784), "3d 4h 3m");
    }

    #[test]
    fn uptime_of_zero_reads_as_zero_seconds() {
        assert_eq!(uptime(0), "0s");
    }

    #[test]
    fn rate_scales_through_byte_units() {
        assert_eq!(rate(0.0), "0 B/s");
        assert_eq!(rate(512.0), "512 B/s");
        assert_eq!(rate(1536.0), "1.5 KiB/s");
        assert_eq!(rate(3_145_728.0), "3.00 MiB/s");
    }

    #[test]
    fn fps_keeps_a_decimal_only_below_ten() {
        // A slow LoRa link must not read as a flat 0.
        assert_eq!(fps(0.4), "0.4/s");
        assert_eq!(fps(12.0), "12/s");
    }

    #[test]
    fn interval_switches_from_milliseconds_to_seconds() {
        assert_eq!(interval(750), "750 ms");
        assert_eq!(interval(4000), "4.0 s");
    }

    #[test]
    fn tq_percent_maps_the_full_byte_range_onto_zero_to_a_hundred() {
        // TQ is a 0..=255 byte. The dashboard leads with a percentage because
        // "94%" means something to a reader who has never heard of TQ.
        assert_eq!(tq_percent(0), 0);
        assert_eq!(tq_percent(255), 100);
        assert_eq!(tq_percent(240), 94);
    }

    #[test]
    fn tq_percent_clamps_out_of_range_input() {
        // The field is a `uint32` on the wire, so a malformed peer can exceed
        // the documented range; it must not produce a percentage over 100.
        assert_eq!(tq_percent(4096), 100);
    }

    #[test]
    fn gate_status_reports_all_on_all_off_and_anything_between() {
        assert_eq!(gate_status(&entry(true, true, true, true)), GateStatus::On);
        assert_eq!(
            gate_status(&entry(false, false, false, false)),
            GateStatus::Off
        );
        assert_eq!(
            gate_status(&entry(true, true, false, true)),
            GateStatus::Mixed
        );
    }

    #[test]
    fn gate_status_carries_its_own_label_and_css_class() {
        assert_eq!(GateStatus::On.label(), "on");
        assert_eq!(GateStatus::Off.label(), "off");
        assert_eq!(GateStatus::Mixed.label(), "mixed");
        // Distinct classes, so the stylesheet can colour them independently.
        assert_ne!(GateStatus::On.css_class(), GateStatus::Off.css_class());
        assert_ne!(GateStatus::On.css_class(), GateStatus::Mixed.css_class());
    }

    #[test]
    fn level_label_names_every_log_level() {
        use wayfinder_protos::wayfinder::v1alpha::LogLevel;
        assert_eq!(level_label(LogLevel::Error as i32), "ERROR");
        assert_eq!(level_label(LogLevel::Warn as i32), "WARN");
        assert_eq!(level_label(LogLevel::Info as i32), "INFO");
        assert_eq!(level_label(LogLevel::Debug as i32), "DEBUG");
        assert_eq!(level_label(LogLevel::Trace as i32), "TRACE");
    }

    #[test]
    fn level_label_falls_back_on_an_unknown_discriminant() {
        // `level` is an `i32` on the wire, so a newer node could send a level
        // this build has no name for. It must render as something, not panic.
        assert_eq!(level_label(99), "?");
    }

    #[test]
    fn timestamp_renders_a_utc_date_and_time() {
        // 2023-11-14 22:13:20 UTC
        assert_eq!(timestamp(1_700_000_000), "2023-11-14 22:13 UTC");
    }

    #[test]
    fn timestamp_of_zero_reads_as_unset() {
        // Zero means "no expiry recorded" across this API. Rendering it as 1970
        // would put a real-looking, alarming date in an expiry column.
        assert_eq!(timestamp(0), "—");
    }

    #[test]
    fn timestamp_handles_a_leap_day() {
        // 2024-02-29 00:00:00 UTC — the case a hand-rolled calendar gets wrong.
        assert_eq!(timestamp(1_709_164_800), "2024-02-29 00:00 UTC");
    }

    /// The filename stamp is the same instant as [`timestamp`], spelled in the
    /// characters a filesystem accepts: no colons, no spaces, and sortable.
    #[test]
    fn filename_stamp_renders_a_sortable_utc_stamp() {
        assert_eq!(filename_stamp(1_700_000_000), "20231114-2213");
        assert_eq!(filename_stamp(1_709_164_800), "20240229-0000");
        assert!(
            !filename_stamp(1_700_000_000).contains([':', ' ', '/', '\\']),
            "a filename stamp may hold nothing a filesystem refuses"
        );
    }

    /// Unlike [`timestamp`], zero cannot be an em dash: this ends up in a
    /// `Content-Disposition` filename, which needs plain characters.
    #[test]
    fn filename_stamp_of_zero_is_still_a_filename() {
        assert_eq!(filename_stamp(0), "unknown");
    }

    #[test]
    fn key_abbreviates_to_its_leading_bytes() {
        assert_eq!(key(&[0xab; 32]), "abababab…");
    }

    #[test]
    fn key_of_a_short_value_is_not_marked_truncated() {
        assert_eq!(key(&[0xde, 0xad]), "dead");
        assert_eq!(key(&[]), "—");
    }

    /// What a copied key must be: all 32 bytes, lowercase, no separators and no
    /// ellipsis — the exact 64 characters `enroll::parse_node_key` accepts on
    /// the other end. A key that arrived abbreviated would fail the handshake
    /// and read as an unreachable provider.
    #[test]
    fn hex_renders_a_whole_key_for_pasting() {
        assert_eq!(hex(&[0xab; 32]), "ab".repeat(32));
        assert_eq!(hex(&[0xab; 32]).len(), 64);
        assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff", "leading zeroes kept");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn log_uptime_is_right_aligned_on_the_seconds_column() {
        // The column must not shift as a node's uptime grows past a digit.
        assert_eq!(log_uptime(12_345), "    12.345s");
        assert_eq!(log_uptime(0), "     0.000s");
        assert_eq!(
            log_uptime(12_345).len(),
            log_uptime(0).len(),
            "every stamp is the same width"
        );
    }

    /// A date names the whole day, so the instant it yields is the one that
    /// day ends at — midnight UTC on the day after.
    #[test]
    fn a_date_becomes_the_instant_that_day_ends() {
        assert_eq!(unix_end_of_day("2026-01-01"), Some(1_767_312_000));
        assert_eq!(unix_end_of_day("2027-02-28"), Some(1_803_859_200));
        assert_eq!(unix_end_of_day("1970-01-01"), Some(86_400));
        // A leap day is a day like any other.
        assert_eq!(
            unix_end_of_day("2028-02-29").map(|end| end - 86_400),
            unix_end_of_day("2028-02-28")
        );
    }

    /// The instant a date yields reads back as that same date, one second
    /// before it ends — the round trip a reader performs when they check what
    /// they picked.
    #[test]
    fn a_date_round_trips_through_the_timestamp_it_names() {
        for date in ["2026-01-01", "2027-02-28", "2028-02-29", "2036-09-07"] {
            let end = unix_end_of_day(date).expect("a real date");
            assert!(
                timestamp(end - 1).starts_with(date),
                "{date} ends on {date}, got {}",
                timestamp(end - 1)
            );
        }
    }

    /// Only the zero-padded form a date input emits is accepted; anything else
    /// is undecidable rather than guessed at.
    #[test]
    fn a_malformed_date_is_refused() {
        assert_eq!(unix_end_of_day(""), None);
        assert_eq!(unix_end_of_day("2026-1-1"), None);
        assert_eq!(unix_end_of_day("2026-13-01"), None);
        assert_eq!(unix_end_of_day("2026-02-30"), None);
        assert_eq!(unix_end_of_day("2026-00-01"), None);
        assert_eq!(unix_end_of_day("2026-01-00"), None);
        assert_eq!(unix_end_of_day("not-a-date"), None);
        // Before the epoch there is no unsigned instant to name.
        assert_eq!(unix_end_of_day("1969-12-31"), None);
    }

    /// A certificate lifetime reads in the unit an operator would have typed
    /// it in, so a policy of "one day" is not shown back as 86400 seconds.
    #[test]
    fn duration_secs_uses_the_largest_whole_unit() {
        assert_eq!(duration_secs(86_400), "1 day");
        assert_eq!(duration_secs(7 * 86_400), "7 days");
        assert_eq!(duration_secs(3_600), "1 hour");
        assert_eq!(duration_secs(12 * 3_600), "12 hours");
        assert_eq!(duration_secs(60), "1 minute");
        assert_eq!(duration_secs(90), "90 seconds");
    }

    /// A lifetime that is not a whole number of larger units keeps its exact
    /// value rather than being rounded into a friendlier-looking lie — this is
    /// a security setting, and "about a day" is not a certificate lifetime.
    #[test]
    fn duration_secs_does_not_round_an_inexact_value() {
        assert_eq!(duration_secs(90_061), "90061 seconds");
        assert_eq!(duration_secs(3_661), "3661 seconds");
    }

    /// A value that divides exactly by a larger unit uses it, even when that
    /// unit is not the one an operator would have reached for first: 90000
    /// seconds is exactly 25 hours, and saying so is more useful than
    /// restating the seconds.
    #[test]
    fn duration_secs_uses_a_larger_unit_whenever_it_divides_exactly() {
        assert_eq!(duration_secs(90_000), "25 hours");
        assert_eq!(duration_secs(5_400), "90 minutes");
    }

    /// Zero is a value the node rejects, but the dashboard can still be asked
    /// to render one (an older node, a hand-edited state file), and must not
    /// produce an empty cell.
    #[test]
    fn duration_secs_renders_zero() {
        assert_eq!(duration_secs(0), "0 seconds");
    }

    /// Nothing to revoke reads as an outcome, not as a count of zero — and one
    /// session is singular, because an operator reading "1 sessions" starts
    /// wondering what else the page got wrong.
    #[test]
    fn sessions_revoked_says_what_happened_at_every_count() {
        assert_eq!(
            sessions_revoked("ops", 0),
            "ops had no active sessions to revoke."
        );
        assert_eq!(sessions_revoked("ops", 1), "Revoked 1 session for ops.");
        assert_eq!(sessions_revoked("ops", 4), "Revoked 4 sessions for ops.");
    }

    /// Every kind the API defines must have a title and a code here. The
    /// fallbacks are only for a node newer than this build.
    #[test]
    fn every_defined_alarm_kind_has_a_title_and_a_code() {
        let kinds = (0..=i32::from(u8::MAX))
            .filter_map(|n| AlarmKind::try_from(n).ok())
            .filter(|kind| *kind != AlarmKind::Unspecified);
        for kind in kinds {
            assert_ne!(
                alarm_title(kind as i32),
                "Unrecognised condition",
                "{kind:?}"
            );
            assert_ne!(alarm_code(kind as i32), "unknown", "{kind:?}");
        }
        for unnamed in [AlarmKind::Unspecified as i32, i32::MAX] {
            assert_eq!(alarm_title(unnamed), "Unrecognised condition");
            assert_eq!(alarm_code(unnamed), "unknown");
        }
    }
}
