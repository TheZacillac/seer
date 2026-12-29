//! The REPL's welcome screen.
//!
//! [`lines`] lays the screen out as toned spans from a [`Session`] (what
//! the REPL knows at startup, all of it local) and the terminal width;
//! [`paint`] colors one line. The split keeps the layout testable without
//! a terminal. `[repl] banner` picks the [`BannerMode`]: the full screen
//! (logo, starter commands, session line, tip, key hints), one compact
//! line, or nothing.
//!
//! The starter commands and tips come from [`catalog`], so they cannot
//! name a command the REPL does not have. Anything that does not fit the
//! width is left out rather than wrapped.

use std::net::IpAddr;

use colored::Colorize;
use seer_core::colors::CatppuccinExt;
use seer_core::BannerMode;

use super::{catalog, commands};

/// What the welcome screen shows about this session.
pub struct Session {
    /// The domain of the most recent history entry that names one.
    pub last_domain: Option<String>,
    /// Domains on the watchlist.
    pub watching: usize,
    /// The output format, when it is not the human default.
    pub output: Option<&'static str>,
    /// The configured nameserver, when there is one.
    pub resolver: Option<String>,
    /// Picks the tip (taken modulo the number of tips).
    pub tip: usize,
}

/// How a span is colored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    /// Quieter than plain text: placeholders, the version.
    Soft,
    /// Descriptions and separators.
    Dim,
    Logo,
    Frame,
    Title,
    Command,
    Count,
    Value,
}

/// A run of text in one tone.
pub struct Span {
    tone: Tone,
    text: String,
}

/// One row of the screen.
pub type Line = Vec<Span>;

fn span(tone: Tone, text: impl Into<String>) -> Span {
    Span {
        tone,
        text: text.into(),
    }
}

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TAGLINE: &str = "domain name helper";
/// The domain the starters use until the history has one.
const PLACEHOLDER_DOMAIN: &str = "example.com";

const LOGO: [(Tone, &str); 5] = [
    (Tone::Frame, "  ✦ ·:*¨¨¨¨¨¨¨¨¨¨¨¨¨¨¨¨*:· ✦"),
    (Tone::Logo, "   ╔═╗    ╔═╗    ╔═╗    ╦═╗"),
    (Tone::Logo, "   ╚═╗    ╠═     ╠═     ╠╦╝"),
    (Tone::Logo, "   ╚═╝    ╚═╝    ╚═╝    ╩╚═"),
    (Tone::Frame, "  ✦ '·:*¨¨¨¨¨¨¨¨¨¨¨¨¨¨*:·' ✦"),
];
/// The column the version and tagline start at, beside the logo.
const SIDE_COLUMN: usize = 33;

/// Key hints, most useful first: the row keeps as many as fit.
const HINTS: [(&str, &str); 4] = [
    ("help", "commands"),
    ("Tab", "complete"),
    ("↑", "history"),
    ("Ctrl-D", "exit"),
];

/// How many history entries [`last_domain`] looks back through.
const HISTORY_LOOKBACK: usize = 50;

/// The welcome screen for `mode`, laid out for a terminal `width` columns
/// wide. Empty for [`BannerMode::Off`].
pub fn lines(mode: BannerMode, session: &Session, width: usize) -> Vec<Line> {
    match mode {
        BannerMode::Full => full(session, width),
        BannerMode::Compact => vec![compact(session), Vec::new()],
        BannerMode::Off => Vec::new(),
    }
}

/// Colors one line for the terminal.
pub fn paint(line: &Line) -> String {
    line.iter()
        .map(|span| {
            let text = span.text.as_str();
            match span.tone {
                Tone::Plain => text.to_string(),
                Tone::Soft => text.subtext0().to_string(),
                Tone::Dim => text.overlay1().to_string(),
                Tone::Logo => text.lavender().to_string(),
                Tone::Frame | Tone::Value => text.sky().to_string(),
                Tone::Title => text.lavender().bold().to_string(),
                Tone::Command => text.ctp_green().to_string(),
                Tone::Count => text.ctp_yellow().to_string(),
            }
        })
        .collect()
}

/// The domain of the newest history entry that names one, looking back
/// [`HISTORY_LOOKBACK`] entries. `newest_first` yields raw history lines.
pub fn last_domain<'a>(newest_first: impl Iterator<Item = &'a str>) -> Option<String> {
    newest_first.take(HISTORY_LOOKBACK).find_map(domain_in)
}

/// The domain a history line was about: the first positional argument of a
/// command that takes a domain, or a bare domain typed on its own. IPs,
/// single labels and anything that fails validation are not domains.
fn domain_in(line: &str) -> Option<String> {
    let tokens = commands::tokenize_line(line).ok()?;
    let first = tokens.first()?.to_lowercase();
    let args = match catalog::find(&first) {
        Some(command) if catalog::takes_domain(command) => &tokens[1..],
        Some(_) => return None,
        None if tokens.len() == 1 => &tokens[..],
        None => return None,
    };
    // Skip dig's `@server`, any `+flag` / `-flag`, and a record type (dig
    // takes `MX example.com` as well as `example.com MX`).
    let candidate = args.iter().find(|arg| {
        !arg.starts_with(['@', '+', '-']) && crate::dig_args::record_type_token(arg).is_none()
    })?;
    if !candidate.contains('.') || candidate.parse::<IpAddr>().is_ok() {
        return None;
    }
    seer_core::validation::normalize_host(candidate).ok()
}

fn width_of(line: &Line) -> usize {
    line.iter().map(|span| span.text.chars().count()).sum()
}

fn full(session: &Session, width: usize) -> Vec<Line> {
    let mut out = vec![Vec::new()];
    out.extend(logo(width));
    out.push(Vec::new());

    let intro = if session.last_domain.is_some() {
        "  Type a domain to look it up, or pick up where you left off:"
    } else {
        "  Type a domain to look it up, or start with a command:"
    };
    out.push(vec![span(Tone::Plain, intro)]);
    out.push(Vec::new());
    out.extend(starters(session, width));
    out.push(Vec::new());

    let facts = session_facts(session, "Watching", true);
    if !facts.is_empty() {
        let mut line = vec![span(Tone::Count, "  ◆ ")];
        line.extend(join(facts));
        out.push(line);
        out.push(Vec::new());
    }

    let (invocation, about) = catalog::TIPS[session.tip % catalog::TIPS.len()];
    out.push(vec![
        span(Tone::Dim, "  Tip: "),
        span(Tone::Command, invocation),
        span(Tone::Soft, format!(" {about}")),
    ]);
    out.push(Vec::new());
    out.push(hints(width));
    out.push(Vec::new());
    out
}

/// The logo with the version and tagline beside it, or below it when the
/// terminal is too narrow for both.
fn logo(width: usize) -> Vec<Line> {
    let mut rows: Vec<Line> = LOGO
        .iter()
        .map(|(tone, text)| vec![span(*tone, *text)])
        .collect();
    let title = [
        span(Tone::Title, "Seer"),
        span(Tone::Soft, format!(" v{VERSION}")),
    ];
    if width >= SIDE_COLUMN + TAGLINE.chars().count() {
        let pad = |row: &Line| " ".repeat(SIDE_COLUMN.saturating_sub(width_of(row)));
        let gap = pad(&rows[2]);
        rows[2].push(span(Tone::Plain, gap));
        rows[2].extend(title);
        let gap = pad(&rows[3]);
        rows[3].push(span(Tone::Plain, gap));
        rows[3].push(span(Tone::Dim, TAGLINE));
    } else {
        let mut below = vec![span(Tone::Plain, "  ")];
        below.extend(title);
        below.push(span(Tone::Dim, format!(" · {TAGLINE}")));
        rows.push(Vec::new());
        rows.push(below);
    }
    rows
}

/// One row per catalog starter, about the last domain when there is one.
/// The descriptions are dropped when the widest row would not fit.
fn starters(session: &Session, width: usize) -> Vec<Line> {
    let (domain, tone) = match &session.last_domain {
        Some(domain) => (domain.as_str(), Tone::Plain),
        None => (PLACEHOLDER_DOMAIN, Tone::Soft),
    };
    let rows: Vec<(&catalog::Starter, String)> = catalog::STARTERS
        .iter()
        .map(|starter| (starter, format!(" {domain} {}", starter.args)))
        .collect();
    let invocation = |(starter, rest): &(&catalog::Starter, String)| {
        starter.command.chars().count() + rest.trim_end().chars().count()
    };
    let column = rows.iter().map(invocation).max().unwrap_or(0) + 3;
    let widest_about = catalog::STARTERS
        .iter()
        .map(|starter| starter.about.chars().count())
        .max()
        .unwrap_or(0);
    let with_about = 4 + column + widest_about <= width;

    rows.iter()
        .map(|row| {
            let (starter, rest) = row;
            let mut line = vec![
                span(Tone::Plain, "    "),
                span(Tone::Command, starter.command),
                span(tone, rest.trim_end()),
            ];
            if with_about {
                line.push(span(Tone::Plain, " ".repeat(column - invocation(row))));
                line.push(span(Tone::Dim, starter.about));
            }
            line
        })
        .collect()
}

/// The session's non-default state, one group of spans per fact: the
/// watchlist count, then (when `settings`) output format and resolver.
fn session_facts(session: &Session, watching: &str, settings: bool) -> Vec<Line> {
    let mut facts = Vec::new();
    if session.watching > 0 {
        let mut fact = vec![
            span(Tone::Plain, format!("{watching} ")),
            span(Tone::Count, session.watching.to_string()),
        ];
        if settings {
            let noun = if session.watching == 1 {
                " domain"
            } else {
                " domains"
            };
            fact.push(span(Tone::Plain, noun));
        }
        facts.push(fact);
    }
    if !settings {
        return facts;
    }
    if let Some(output) = session.output {
        facts.push(vec![
            span(Tone::Plain, "output "),
            span(Tone::Value, output),
        ]);
    }
    if let Some(resolver) = &session.resolver {
        facts.push(vec![
            span(Tone::Plain, "resolver "),
            span(Tone::Value, resolver.as_str()),
        ]);
    }
    facts
}

/// Joins groups of spans with a dim ` · `.
fn join(groups: Vec<Line>) -> Line {
    let mut line = Vec::new();
    for (i, group) in groups.into_iter().enumerate() {
        if i > 0 {
            line.push(span(Tone::Dim, " · "));
        }
        line.extend(group);
    }
    line
}

/// As many of [`HINTS`] as fit in `width`; always at least `help`.
fn hints(width: usize) -> Line {
    let mut line = vec![span(Tone::Plain, "  ")];
    for (i, (key, label)) in HINTS.iter().enumerate() {
        let hint = [
            span(Tone::Plain, if i == 0 { "" } else { "   " }),
            span(Tone::Command, *key),
            span(Tone::Dim, format!(" {label}")),
        ];
        let hint_width: usize = hint.iter().map(|s| s.text.chars().count()).sum();
        if i > 0 && width_of(&line) + hint_width > width {
            break;
        }
        line.extend(hint);
    }
    line
}

fn compact(session: &Session) -> Line {
    let mut groups = vec![vec![
        span(Tone::Frame, "✦"),
        span(Tone::Title, " seer"),
        span(Tone::Soft, format!(" {VERSION}")),
    ]];
    groups.extend(session_facts(session, "watching", false));
    if let Some(domain) = &session.last_domain {
        groups.push(vec![
            span(Tone::Plain, "last "),
            span(Tone::Plain, domain.as_str()),
        ]);
    }
    groups.push(vec![
        span(Tone::Command, "help"),
        span(Tone::Dim, " for commands"),
    ]);
    join(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session {
            last_domain: None,
            watching: 0,
            output: None,
            resolver: None,
            tip: 0,
        }
    }

    /// The screen as plain text, one string per row.
    fn text(mode: BannerMode, session: &Session, width: usize) -> Vec<String> {
        lines(mode, session, width)
            .iter()
            .map(|line| line.iter().map(|span| span.text.as_str()).collect())
            .collect()
    }

    #[test]
    fn first_run_shows_placeholder_starters_and_no_session_line() {
        let screen = text(BannerMode::Full, &session(), 80);
        assert_eq!(
            screen,
            [
                "".to_string(),
                "  ✦ ·:*¨¨¨¨¨¨¨¨¨¨¨¨¨¨¨¨*:· ✦".to_string(),
                "   ╔═╗    ╔═╗    ╔═╗    ╦═╗".to_string(),
                format!("   ╚═╗    ╠═     ╠═     ╠╦╝      Seer v{VERSION}"),
                "   ╚═╝    ╚═╝    ╚═╝    ╩╚═      domain name helper".to_string(),
                "  ✦ '·:*¨¨¨¨¨¨¨¨¨¨¨¨¨¨*:·' ✦".to_string(),
                "".to_string(),
                "  Type a domain to look it up, or start with a command:".to_string(),
                "".to_string(),
                "    lookup example.com   registration data, RDAP first".to_string(),
                "    dig example.com MX   DNS records, dig style".to_string(),
                "    status example.com   HTTP, SSL and expiry in one check".to_string(),
                "    audit example.com    graded security audit".to_string(),
                "".to_string(),
                "  Tip: lookup <domain> or just type the domain, no command needed".to_string(),
                "".to_string(),
                "  help commands   Tab complete   ↑ history   Ctrl-D exit".to_string(),
                "".to_string(),
            ]
        );
    }

    #[test]
    fn a_returning_session_uses_its_last_domain_and_shows_its_state() {
        let session = Session {
            last_domain: Some("acme.dev".to_string()),
            watching: 4,
            output: Some("json"),
            resolver: Some("tls://1.1.1.1".to_string()),
            tip: 1,
        };
        let screen = text(BannerMode::Full, &session, 80);
        assert!(screen.contains(&"    dig acme.dev MX   DNS records, dig style".to_string()));
        assert!(screen.iter().any(|row| row.ends_with("left off:")));
        assert!(screen.contains(
            &"  ◆ Watching 4 domains · output json · resolver tls://1.1.1.1".to_string()
        ));
        assert!(screen
            .contains(&"  Tip: info <domain> merges RDAP and WHOIS into one view".to_string()));
        assert!(!screen.iter().any(|row| row.contains("example.com")));
    }

    #[test]
    fn the_session_line_shows_only_what_is_set() {
        let one = Session {
            watching: 1,
            ..session()
        };
        assert!(text(BannerMode::Full, &one, 80).contains(&"  ◆ Watching 1 domain".to_string()));

        let json = Session {
            output: Some("json"),
            ..session()
        };
        assert!(text(BannerMode::Full, &json, 80).contains(&"  ◆ output json".to_string()));
    }

    #[test]
    fn a_narrow_terminal_drops_what_does_not_fit() {
        let screen = text(BannerMode::Full, &session(), 40);
        // The version moves below the logo, descriptions and late hints go.
        assert!(screen.contains(&format!("  Seer v{VERSION} · domain name helper")));
        assert!(screen.contains(&"    dig example.com MX".to_string()));
        assert!(screen.contains(&"  help commands   Tab complete".to_string()));
    }

    #[test]
    fn a_long_domain_drops_the_descriptions_instead_of_overflowing() {
        let domain = format!("{}.example.com", "a".repeat(40));
        let long = Session {
            last_domain: Some(domain.clone()),
            ..session()
        };
        assert!(text(BannerMode::Full, &long, 80).contains(&format!("    dig {domain} MX")));
    }

    #[test]
    fn compact_is_one_line_and_off_is_nothing() {
        assert_eq!(
            text(BannerMode::Compact, &session(), 80),
            [
                format!("✦ seer {VERSION} · help for commands"),
                String::new()
            ]
        );
        let session = Session {
            last_domain: Some("acme.dev".to_string()),
            watching: 4,
            output: Some("json"),
            ..session()
        };
        assert_eq!(
            text(BannerMode::Compact, &session, 80)[0],
            format!("✦ seer {VERSION} · watching 4 · last acme.dev · help for commands")
        );
        assert!(lines(BannerMode::Off, &session, 80).is_empty());
    }

    #[test]
    fn the_tip_index_wraps() {
        let wrapped = Session {
            tip: catalog::TIPS.len(),
            ..session()
        };
        assert_eq!(
            text(BannerMode::Full, &wrapped, 80),
            text(BannerMode::Full, &session(), 80)
        );
    }

    #[test]
    fn last_domain_reads_the_newest_entry_that_names_one() {
        for (line, want) in [
            ("lookup Example.COM", Some("example.com")),
            ("example.org", Some("example.org")),
            (
                "dig @8.8.8.8 www.example.com MX +short",
                Some("www.example.com"),
            ),
            ("dns example.net", Some("example.net")),
            // Regression: a record type first made the line count as none.
            ("dig MX example.com", Some("example.com")),
            ("diff a.example b.example", Some("a.example")),
            // Not about a domain.
            ("dig -x 192.0.2.1", None),
            ("rdap 192.0.2.1", None),
            ("rdap AS15169", None),
            ("bulk lookup domains.txt", None),
            ("tld com", None),
            ("set output json", None),
            ("watch add example.com", None),
            ("not a command", None),
            ("lookup \"unbalanced", None),
        ] {
            assert_eq!(domain_in(line).as_deref(), want, "{line}");
        }

        let history = [
            "help",
            "set output json",
            "status acme.dev",
            "whois old.example",
        ];
        assert_eq!(
            last_domain(history.into_iter()).as_deref(),
            Some("acme.dev")
        );
        assert_eq!(last_domain(["help", "clear"].into_iter()), None);
    }

    #[test]
    fn last_domain_stops_looking_after_the_lookback() {
        let mut history = vec!["help"; HISTORY_LOOKBACK];
        history.push("whois old.example");
        assert_eq!(last_domain(history.into_iter()), None);
    }
}
