//! Intent (`Action`) and message (`Msg`) types plus per-lens data/state.

use crossterm::event::Event;
use seer_core::RecordType;

pub use crate::tui::lenses::LensKey;

/// The four screen sections, in Tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    Domain,
    #[default]
    Function,
    Options,
    Details,
}

impl Section {
    pub const ALL: [Section; 4] = [
        Section::Domain,
        Section::Function,
        Section::Options,
        Section::Details,
    ];

    /// A box title: the section's number, then `name`.
    pub fn title(self, name: &str) -> String {
        format!("{} {name}", self.number())
    }

    /// Its number in the box titles and the `1`–`4` keys.
    pub fn number(self) -> u8 {
        match self {
            Section::Domain => 1,
            Section::Function => 2,
            Section::Options => 3,
            Section::Details => 4,
        }
    }
}

/// Which text field an `InputMode::Field` is editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditTarget {
    Target,
    WatchAdd,
    TldFilter,
    /// Live `/`-filter for a table lens (subdomains/history/propagation).
    LensFilter,
    /// The `Space` lens switcher's query.
    Switcher,
    /// A typed option field (`↵` in the Options section).
    Option(crate::tui::options::OptId),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InputMode {
    #[default]
    Normal,
    Command(crate::tui::line_editor::LineEditor),
    Field {
        target: EditTarget,
        buf: crate::tui::line_editor::LineEditor,
    },
}

/// A parameterized lookup request. The single source of truth for what
/// `data::fetch` runs and which lens key owns the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchReq {
    Overview(String),
    Whois(String),
    RdapDomain(String),
    RdapIp(String),
    RdapAsn(u32),
    /// A dig-style query (the Records lens).
    Dns {
        domain: String,
        record_type: RecordType,
        nameserver: Option<String>,
    },
    Dnssec(String),
    Compare {
        domain: String,
        record_type: RecordType,
        a: String,
        b: String,
    },
    /// An iterative trace from the root servers (the Trace lens).
    /// It takes no nameserver: the walk asks each zone's own servers.
    Trace {
        domain: String,
        record_type: RecordType,
    },
    Ssl(String),
    Status(String),
    Prop(String),
    Reverse(String),
    Avail(String),
    Tld(String),
    Diff {
        a: String,
        b: String,
    },
    Watch,
    History,
    Subdomains(String),
    Headers(String),
    /// `opt_ins`: also run every opt-in check (`--with all`).
    Audit {
        domain: String,
        opt_ins: bool,
    },
    Takeover(String),
    Blocklist(String),
    Routing(String),
}

impl FetchReq {
    /// The registry lens key this request's result belongs to.
    pub fn lens_key(&self) -> LensKey {
        match self {
            FetchReq::Overview(_) => LensKey::Overview,
            FetchReq::Whois(_) => LensKey::Whois,
            FetchReq::RdapDomain(_) | FetchReq::RdapIp(_) | FetchReq::RdapAsn(_) => LensKey::Rdap,
            FetchReq::Dns { .. } => LensKey::Dns,
            FetchReq::Dnssec(_) => LensKey::Dnssec,
            FetchReq::Compare { .. } => LensKey::Compare,
            FetchReq::Trace { .. } => LensKey::Trace,
            FetchReq::Ssl(_) => LensKey::Ssl,
            FetchReq::Status(_) => LensKey::Status,
            FetchReq::Prop(_) => LensKey::Propagation,
            FetchReq::Reverse(_) => LensKey::Reverse,
            FetchReq::Avail(_) => LensKey::Avail,
            FetchReq::Tld(_) => LensKey::Tld,
            FetchReq::Diff { .. } => LensKey::Diff,
            FetchReq::Watch => LensKey::Watch,
            FetchReq::History => LensKey::History,
            FetchReq::Subdomains(_) => LensKey::Subdomains,
            FetchReq::Headers(_) => LensKey::Headers,
            FetchReq::Audit { .. } => LensKey::Audit,
            FetchReq::Takeover(_) => LensKey::Takeover,
            FetchReq::Blocklist(_) => LensKey::Blocklist,
            FetchReq::Routing(_) => LensKey::Routing,
        }
    }

    /// Human label for what this request queries (loading indicator text).
    pub fn target(&self) -> String {
        match self {
            FetchReq::Overview(d)
            | FetchReq::Whois(d)
            | FetchReq::RdapDomain(d)
            | FetchReq::RdapIp(d)
            | FetchReq::Dnssec(d)
            | FetchReq::Ssl(d)
            | FetchReq::Status(d)
            | FetchReq::Prop(d)
            | FetchReq::Reverse(d)
            | FetchReq::Avail(d)
            | FetchReq::Tld(d)
            | FetchReq::Subdomains(d)
            | FetchReq::Headers(d)
            | FetchReq::Takeover(d)
            | FetchReq::Blocklist(d)
            | FetchReq::Routing(d) => d.clone(),
            FetchReq::RdapAsn(n) => format!("AS{n}"),
            FetchReq::Dns { domain, .. }
            | FetchReq::Compare { domain, .. }
            | FetchReq::Trace { domain, .. }
            | FetchReq::Audit { domain, .. } => domain.clone(),
            FetchReq::Diff { a, b } => format!("{a} ⇄ {b}"),
            FetchReq::Watch => "watchlist".to_string(),
            FetchReq::History => "history".to_string(),
        }
    }
}

/// Parameters for a streaming Follow run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowParams {
    pub domain: String,
    pub iterations: usize,
    pub interval_secs: u64,
    /// Generation tag — stale callbacks from a superseded run are dropped.
    pub gen: u64,
}

/// Parameters for a streaming Bulk run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkParams {
    pub op: String, // "lookup" | "status" | "dig" | "avail" | "info"
    pub domains: Vec<String>,
    /// Generation tag — stale callbacks from a superseded run are dropped.
    pub gen: u64,
}

/// Side-effecting intents returned by `App`/components for the loop to perform.
#[derive(Debug, Clone)]
pub enum Action {
    Quit,
    /// Parameterized lookup with a generation tag for stale-result detection.
    Fetch {
        req: FetchReq,
        gen: u64,
    },
    /// Abort the lens's in-flight fetch: its generation moved on (new
    /// target, option or request), so its result would be dropped anyway, and
    /// an active scan should not keep probing hosts for nothing.
    CancelFetch(LensKey),
    Copy {
        text: String,
        label: String,
    },
    StartFollow(FollowParams),
    /// Cancel the in-flight live-follow run (its background DNS loop), if any.
    StopFollow,
    StartBulk(BulkParams),
    /// Cancel the in-flight bulk run (aborts its background task), if any.
    StopBulk,
    /// Trigger a bulk run from a newline-separated domain file (read off-thread in mod.rs).
    StartBulkFromFile {
        op: String,
        path: String,
        gen: u64,
    },
    /// Export bulk results. `name` is the preferred file name in the working
    /// directory; an existing file is never overwritten (`mod.rs` picks the
    /// first free `-N` suffix).
    WriteCsv {
        name: String,
        contents: String,
    },
    /// Add or remove a domain from the watchlist. Handled in `mod.rs`.
    /// `gen` is the watch lens's current fetch generation so the post-mutation
    /// refresh `Msg::Data` is not dropped by the staleness guard.
    WatchMutate {
        add: Option<String>,
        remove: Option<String>,
        gen: u64,
        /// The results on screen, kept for the domains the edit leaves.
        known: Vec<seer_core::WatchResult>,
    },
    /// Show the watchlist after an edit, checking only the domains with no
    /// result in `known`.
    RefreshWatch {
        gen: u64,
        known: Vec<seer_core::WatchResult>,
    },
    /// Clear all lookup history. Handled in `mod.rs`. `gen` is the history
    /// lens's current fetch generation (see `WatchMutate`).
    HistoryClear {
        gen: u64,
    },
}

/// Per-lens payload — the shared `Payload` enum under its TUI-local name.
pub use crate::payload::Payload as LensData;

#[derive(Debug, Clone, Default)]
pub enum LensState {
    #[default]
    Idle,
    Loading,
    Loaded(LensData),
    Error(String),
}

#[derive(Debug)]
pub enum Msg {
    /// A store edit finished; the lens showing the store refreshes, unless
    /// `gen` was superseded meanwhile (by another edit, which refreshes).
    WatchEdited {
        gen: u64,
        known: Vec<seer_core::WatchResult>,
    },
    HistoryCleared {
        gen: u64,
    },
    Input(Event),
    Tick,
    Data {
        lens: LensKey,
        gen: u64,
        result: Result<LensData, String>,
    },
    CopyResult {
        ok: bool,
        label: String,
    },
    /// A status-bar notice from a side effect that is not a clipboard copy
    /// (CSV export, bulk file load, watchlist edit). `tone` colors it.
    Toast {
        tone: crate::tui::theme::Tone,
        msg: String,
    },
    FollowStep {
        gen: u64,
        it: Box<seer_core::dns::FollowIteration>,
    },
    FollowDone {
        gen: u64,
    },
    BulkStep {
        gen: u64,
        result: Box<seer_core::bulk::BulkResult>,
    },
    BulkDone {
        gen: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_req_lens_keys() {
        assert_eq!(FetchReq::RdapIp("1.2.3.4".into()).lens_key(), "rdap");
        assert_eq!(FetchReq::Dnssec("x".into()).lens_key(), "dnssec");
        assert_eq!(
            FetchReq::Compare {
                domain: "x".into(),
                record_type: RecordType::A,
                a: "8.8.8.8".into(),
                b: "1.1.1.1".into()
            }
            .lens_key(),
            "compare"
        );
        let trace = FetchReq::Trace {
            domain: "x".into(),
            record_type: RecordType::A,
        };
        assert_eq!(trace.lens_key(), "trace");
        assert_eq!(trace.target(), "x");
        assert_eq!(FetchReq::Tld(".com".into()).lens_key(), "tld");
        assert_eq!(FetchReq::Headers("x".into()).lens_key(), "headers");
        assert_eq!(
            FetchReq::Audit {
                domain: "x".into(),
                opt_ins: false,
            }
            .lens_key(),
            "audit"
        );
        assert_eq!(
            FetchReq::Audit {
                domain: "x".into(),
                opt_ins: false,
            }
            .target(),
            "x"
        );
        assert_eq!(FetchReq::Takeover("x".into()).lens_key(), "takeover");
        assert_eq!(FetchReq::Blocklist("x".into()).lens_key(), "blocklist");
        assert_eq!(FetchReq::Routing("x".into()).lens_key(), "routing");
        assert_eq!(FetchReq::Dnssec("x".into()).lens_key(), "dnssec");
        assert_eq!(FetchReq::RdapAsn(15169).target(), "AS15169");
    }

    #[test]
    fn input_mode_default_and_focus() {
        assert_eq!(InputMode::Normal, InputMode::default());
        assert_eq!(Section::Details.number(), 4);
    }
}
