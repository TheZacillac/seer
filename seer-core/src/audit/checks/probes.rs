//! Active probes: checks that send the host requests a passive lookup
//! would not. Each is opt-in ([`CheckSpec::opt_in`]) and active
//! ([`CheckSpec::active`]), so it runs only when the CLI's `--with` names
//! it — never from a server that audits on other people's behalf. Every
//! probe is small, fixed and read-only:
//!
//! - `web.cors` — one GET of the home page with a made-up `Origin`; an
//!   answer that echoes it back is a CORS policy that trusts any site.
//! - `web.exposed-files` — GETs of [`EXPOSED_FILES`], each believed only
//!   when the body looks like the file (a soft 404 says nothing).
//! - `web.ports` — TCP connects to [`RISKY_PORTS`] on the host's public
//!   addresses (at most [`MAX_ADDRESSES`]), [`PORT_CONCURRENCY`] at a
//!   time, each bounded by [`CONNECT_TIMEOUT`]; nothing is sent once
//!   connected.
//! - `dns.guess` — A lookups of [`GUESS_LABELS`] under the domain,
//!   [`GUESS_CONCURRENCY`] at a time; skipped when a wildcard answers
//!   every name.
//!
//! Addresses go through `net::resolve_public_host` and URLs through the
//! guarded fetcher, so private and reserved addresses stay refused.

use std::net::SocketAddr;
use std::time::Duration;

use futures::future::BoxFuture;
use futures::StreamExt;

use super::exposure::RISKY_PORTS;
use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dns::RecordType;
use crate::http::{FetchedResponse, SendError};

const W: Category = Category::Web;
const D: Category = Category::Dns;
const CORS_CHECK: &str = "web.cors";
const FILES_CHECK: &str = "web.exposed-files";
const PORTS_CHECK: &str = "web.ports";
const GUESS_CHECK: &str = "dns.guess";

/// At most this many of the host's addresses are port-probed.
const MAX_ADDRESSES: usize = 2;
/// Connects in flight at once.
const PORT_CONCURRENCY: usize = 8;
/// Each connect's limit: an open port answers well within it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Name lookups in flight at once.
const GUESS_CONCURRENCY: usize = 8;

const fn active(
    checks: &'static [(&'static str, Category)],
    run: super::Runner,
    about: &'static str,
) -> CheckSpec {
    CheckSpec {
        checks,
        run,
        third_party: false,
        opt_in: Some(about),
        active: true,
    }
}

pub(crate) const CORS: CheckSpec = active(
    &[(CORS_CHECK, W)],
    run_cors,
    "One GET with a made-up Origin, to see whether CORS trusts any site",
);
pub(crate) const FILES: CheckSpec = active(
    &[(FILES_CHECK, W)],
    run_files,
    "Asks for /.git/HEAD, /.git/config, /.env, /server-status and /.DS_Store",
);
pub(crate) const PORTS: CheckSpec = active(
    &[(PORTS_CHECK, W)],
    run_ports,
    "TCP connects (nothing sent) to risky ports: remote desktop, databases, admin panels",
);
pub(crate) const GUESS: CheckSpec = active(
    &[(GUESS_CHECK, D)],
    run_guess,
    "Looks up common internal names under the domain (dev, staging, admin, vpn...)",
);

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "web.cors.any-origin-credentials",
    "web.cors.any-origin",
    "web.exposed-files.found",
    "web.ports.risky-open",
    "dns.guess.found",
];

// --- CORS -----------------------------------------------------------------

fn run_cors<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let origin = format!("https://{}.example", crate::dns::random_probe_label());
        let fetched = ctx
            .auditor
            .fetcher()
            .with_origin(origin.clone())
            .get_head_traced(&format!("https://{}/", ctx.host))
            .await
            .result;
        let mut out = CheckOutput::default();
        match fetched {
            Ok(head) => out.ran(
                CORS_CHECK,
                W,
                assess_cors(
                    ctx.host,
                    &origin,
                    head.header("access-control-allow-origin"),
                    head.header("access-control-allow-credentials"),
                ),
            ),
            Err(SendError::Connect(_)) => out.not_applicable(CORS_CHECK, W, "no HTTPS listener"),
            Err(SendError::Other(e)) => out.failed(CORS_CHECK, W, &e),
        }
        out
    })
}

/// A CORS answer that echoes a stranger's origin. With credentials any
/// site can read the page as the signed-in visitor (High); without, any
/// site can read what anyone may see (Low). `*` without credentials is the
/// deliberate public-API form and is not flagged. Pure.
pub(crate) fn assess_cors(
    host: &str,
    origin: &str,
    allow_origin: Option<&str>,
    allow_credentials: Option<&str>,
) -> Vec<Finding> {
    let echoed = allow_origin.is_some_and(|v| v.trim().eq_ignore_ascii_case(origin));
    if !echoed {
        return Vec::new();
    }
    let credentials = allow_credentials.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let evidence = format!(
        "Origin: {origin} got Access-Control-Allow-Origin: {origin}{}",
        if credentials {
            ", Access-Control-Allow-Credentials: true"
        } else {
            ""
        }
    );
    let fix = "Answer CORS requests only for a list of trusted origins; never echo the Origin header back.";
    vec![if credentials {
        Finding::new(
            "web.cors.any-origin-credentials",
            W,
            Severity::High,
            host,
            "CORS lets any website read responses with the visitor's cookies",
        )
    } else {
        Finding::new(
            "web.cors.any-origin",
            W,
            Severity::Low,
            host,
            "CORS echoes any website's origin",
        )
    }
    .evidence(evidence)
    .fix(fix)]
}

// --- Exposed files ----------------------------------------------------------

/// What a body must look like for the file to count.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Looks {
    /// Starts with this text.
    Prefix(&'static str),
    /// Contains this text.
    Contains(&'static str),
    /// Every non-blank, non-comment line is `NAME=value`.
    EnvFile,
}

/// Paths that should never be served, how to recognise each, and how bad
/// it is. Sorted by path (test-enforced).
pub(crate) const EXPOSED_FILES: &[(&str, Looks, Severity)] = &[
    (
        "/.DS_Store",
        Looks::Prefix("\0\0\0\u{1}Bud1"),
        Severity::Low,
    ),
    ("/.env", Looks::EnvFile, Severity::High),
    ("/.git/HEAD", Looks::Prefix("ref: refs/"), Severity::High),
    ("/.git/config", Looks::Contains("[core]"), Severity::High),
    (
        "/server-status",
        Looks::Contains("Apache Server Status"),
        Severity::Medium,
    ),
];

/// True when `body` looks like the file. Pure.
pub(crate) fn looks_like(looks: Looks, body: &str) -> bool {
    match looks {
        Looks::Prefix(p) => body.starts_with(p),
        Looks::Contains(c) => body.contains(c),
        Looks::EnvFile => {
            let mut lines = body
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .peekable();
            lines.peek().is_some()
                && lines.all(|l| {
                    l.split_once('=').is_some_and(|(k, _)| {
                        let k = k.trim().trim_start_matches("export ");
                        !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    })
                })
        }
    }
}

fn run_files<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        // Redirects are not followed: a file is served where it is asked for.
        let fetcher = ctx.auditor.fetcher().without_redirects();
        let mut found = Vec::new();
        let mut out = CheckOutput::default();
        for &(path, looks, severity) in EXPOSED_FILES {
            let fetched = fetcher
                .get_traced(&format!("https://{}{path}", ctx.host))
                .await
                .result;
            match fetched {
                Ok(FetchedResponse { head, body }) => {
                    if head.status == 200 && looks_like(looks, &body) {
                        found.push((path, severity));
                    }
                }
                Err(SendError::Connect(_)) => {
                    out.not_applicable(FILES_CHECK, W, "no HTTPS listener");
                    return out;
                }
                Err(SendError::Other(e)) => {
                    out.failed(FILES_CHECK, W, &e);
                    return out;
                }
            }
        }
        out.ran(FILES_CHECK, W, assess_files(ctx.host, &found));
        out
    })
}

/// One finding for every file found, at the worst file's severity. Pure.
pub(crate) fn assess_files(host: &str, found: &[(&str, Severity)]) -> Vec<Finding> {
    let Some(worst) = found.iter().map(|(_, s)| *s).max() else {
        return Vec::new();
    };
    let paths: Vec<&str> = found.iter().map(|(p, _)| *p).collect();
    vec![Finding::new(
        "web.exposed-files.found",
        W,
        worst,
        host,
        "The site serves files that should never be public",
    )
    .evidence(paths.join(", "))
    .subjects(paths)
    .fix("Remove them from the web root or block them at the server, and rotate any secret they held (.env, .git).")]
}

// --- Ports ------------------------------------------------------------------

fn run_ports<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        let addrs = match crate::net::resolve_public_host(ctx.host, 443).await {
            Ok(addrs) => addrs,
            Err(e) => {
                out.failed(PORTS_CHECK, W, &e);
                return out;
            }
        };
        let targets: Vec<SocketAddr> = addrs
            .iter()
            .take(MAX_ADDRESSES)
            .flat_map(|a| {
                RISKY_PORTS
                    .iter()
                    .map(move |(port, _)| SocketAddr::new(a.ip(), *port))
            })
            .collect();
        let results: Vec<_> = futures::stream::iter(targets)
            .map(|target| async move {
                let connect = tokio::net::TcpStream::connect(target);
                let result = tokio::time::timeout(CONNECT_TIMEOUT, connect).await;
                // A timeout is a port that dropped the packet: closed.
                (target, result.map_or(Ok(false), |r| r.map(|_| true)))
            })
            .buffer_unordered(PORT_CONCURRENCY)
            .collect()
            .await;
        match open_ports(results) {
            Some(open) => out.ran(PORTS_CHECK, W, assess_ports(ctx.host, open)),
            None => out.incomplete(PORTS_CHECK, W, "this machine has no route to the host"),
        }
        out
    })
}

/// The ports that accepted, or `None` when no connect ever left this machine
/// (an IPv6-only host seen from IPv4), which says nothing about them. "Host
/// unreachable" is also what a firewall that rejects sends back, so it
/// counts as closed. Pure.
fn open_ports(results: Vec<(SocketAddr, std::io::Result<bool>)>) -> Option<Vec<SocketAddr>> {
    let unrouted = |(_, r): &(_, std::io::Result<bool>)| {
        r.as_ref().is_err_and(|e| {
            e.kind() != std::io::ErrorKind::HostUnreachable && crate::dns::is_local_no_route(e)
        })
    };
    if !results.is_empty() && results.iter().all(unrouted) {
        return None;
    }
    let open = |(target, r): (SocketAddr, _)| matches!(r, Ok(true)).then_some(target);
    Some(results.into_iter().filter_map(open).collect())
}

/// An open risky port is Medium, as in `web.exposure`. Pure.
pub(crate) fn assess_ports(host: &str, mut open: Vec<SocketAddr>) -> Vec<Finding> {
    if open.is_empty() {
        return Vec::new();
    }
    open.sort();
    let listed: Vec<String> = open
        .iter()
        .map(|a| {
            let service = RISKY_PORTS
                .iter()
                .find(|(p, _)| *p == a.port())
                .map_or("", |(_, s)| *s);
            format!("{a} ({service})")
        })
        .collect();
    vec![Finding::new(
        "web.ports.risky-open",
        W,
        Severity::Medium,
        host,
        "A remote-access, database or management port accepts connections",
    )
    .evidence(listed.join(", "))
    // Ports only: CDN addresses rotate, and each would read as a new finding.
    .subjects(
        open.iter()
            .map(|a| a.port().to_string())
            .collect::<std::collections::BTreeSet<_>>(),
    )
    .fix("Close the port at the firewall, or allow only known addresses or a VPN.")]
}

// --- Name guessing -----------------------------------------------------------

/// Common names for hosts that should not be public, guessed under the
/// domain. Sorted (test-enforced).
pub(crate) const GUESS_LABELS: &[&str] = &[
    "admin",
    "backup",
    "beta",
    "ci",
    "db",
    "debug",
    "demo",
    "dev",
    "git",
    "gitlab",
    "grafana",
    "internal",
    "intranet",
    "jenkins",
    "jira",
    "kibana",
    "legacy",
    "old",
    "phpmyadmin",
    "preprod",
    "prometheus",
    "qa",
    "remote",
    "sandbox",
    "stage",
    "staging",
    "test",
    "uat",
    "vpn",
];

fn run_guess<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        let dns = &ctx.auditor.dns;
        match &ctx.wildcard_probe().await.1 {
            Ok(records) if !records.is_empty() => {
                out.not_applicable(GUESS_CHECK, D, "a wildcard answers every name");
                return out;
            }
            Ok(_) => {}
            Err(e) => {
                out.failed(GUESS_CHECK, D, e);
                return out;
            }
        }
        let domain = ctx.domain;
        // Collected first: a lazy closure in the stream trips the borrow
        // checker's higher-ranked lifetimes inside the boxed future.
        let lookups: Vec<_> = GUESS_LABELS
            .iter()
            .map(|label| {
                let name = format!("{label}.{domain}");
                async move {
                    let records = dns.resolve(&name, RecordType::A, None).await;
                    records.is_ok_and(|r| !r.is_empty()).then_some(name)
                }
            })
            .collect();
        let found: Vec<String> = futures::stream::iter(lookups)
            .buffer_unordered(GUESS_CONCURRENCY)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        out.ran(GUESS_CHECK, D, assess_guess(ctx.domain, found));
        out
    })
}

/// Names that resolved, as one Info finding: worth a look, not a fault. Pure.
pub(crate) fn assess_guess(domain: &str, mut found: Vec<String>) -> Vec<Finding> {
    if found.is_empty() {
        return Vec::new();
    }
    found.sort();
    vec![Finding::new(
        "dns.guess.found",
        D,
        Severity::Info,
        domain,
        "Guessable names for internal-looking hosts resolve",
    )
    .evidence(found.join(", "))
    .fix("Check that each is meant to be public; keep staging, admin and CI hosts behind a VPN or access control.")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted() {
        assert!(GUESS_LABELS.windows(2).all(|w| w[0] < w[1]), "GUESS_LABELS");
        assert!(
            EXPOSED_FILES.windows(2).all(|w| w[0].0 < w[1].0),
            "EXPOSED_FILES"
        );
    }

    #[test]
    fn every_spec_is_an_active_opt_in() {
        for spec in [CORS, FILES, PORTS, GUESS] {
            assert!(spec.opt_in.is_some() && spec.active && !spec.third_party);
        }
        let names: Vec<&str> = [CORS, FILES, PORTS, GUESS]
            .iter()
            .map(|s| s.checks[0].0)
            .collect();
        assert_eq!(names, [CORS_CHECK, FILES_CHECK, PORTS_CHECK, GUESS_CHECK]);
    }

    #[test]
    fn only_an_echoed_origin_is_a_cors_finding() {
        let o = "https://seer-probe-1.example";
        assert!(assess_cors("h", o, None, None).is_empty());
        assert!(assess_cors("h", o, Some("*"), None).is_empty());
        assert!(assess_cors("h", o, Some("https://app.h"), Some("true")).is_empty());
        let f = assess_cors("h", o, Some(o), None);
        assert_eq!(
            (f[0].id, f[0].severity),
            ("web.cors.any-origin", Severity::Low)
        );
        let f = assess_cors("h", o, Some(o), Some("true"));
        assert_eq!(
            (f[0].id, f[0].severity),
            ("web.cors.any-origin-credentials", Severity::High)
        );
    }

    #[test]
    fn a_file_counts_only_when_its_body_looks_like_it() {
        let env = EXPOSED_FILES[1].1;
        assert!(looks_like(
            env,
            "# app\nDB_PASSWORD=x\nexport API_KEY = y\n"
        ));
        assert!(!looks_like(env, "<html><body>Not found</body></html>"));
        assert!(!looks_like(env, ""));
        let head = EXPOSED_FILES[2].1;
        assert!(looks_like(head, "ref: refs/heads/main\n"));
        assert!(!looks_like(head, "<!doctype html>"));
        let f = assess_files(
            "h",
            &[("/.DS_Store", Severity::Low), ("/.env", Severity::High)],
        );
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].evidence.as_deref(), Some("/.DS_Store, /.env"));
        assert_eq!(f[0].subjects, ["/.DS_Store", "/.env"]);
        assert!(assess_files("h", &[]).is_empty());
    }

    #[test]
    fn open_ports_and_guessed_names_map_to_findings() {
        let f = assess_ports("h", vec!["192.0.2.1:3389".parse().unwrap()]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].evidence.as_deref(), Some("192.0.2.1:3389 (RDP)"));
        // Regression: no subjects, so a baseline accepted every later port.
        assert_eq!(f[0].subjects, ["3389"]);
        // Regression: a rotating address made the same port a new finding.
        let addrs = ["192.0.2.2:3389", "192.0.2.3:3389"].map(|a| a.parse().unwrap());
        assert_eq!(assess_ports("h", addrs.to_vec())[0].subjects, ["3389"]);
        assert!(assess_ports("h", vec![]).is_empty());
        let f = assess_guess(
            "example.com",
            vec!["dev.example.com".into(), "admin.example.com".into()],
        );
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(
            f[0].evidence.as_deref(),
            Some("admin.example.com, dev.example.com")
        );
    }

    /// Regression: a host this machine cannot route to read as "no risky
    /// port open".
    #[test]
    fn ports_are_unknown_only_when_nothing_was_routable() {
        use std::io::ErrorKind::{ConnectionRefused, HostUnreachable, NetworkUnreachable};
        let at = |port: u16| SocketAddr::from(([192, 0, 2, 1], port));
        let unrouted = |port| (at(port), Err(NetworkUnreachable.into()));
        assert_eq!(open_ports(vec![unrouted(21), unrouted(22)]), None);
        let refused = (at(22), Err(ConnectionRefused.into()));
        assert_eq!(open_ports(vec![unrouted(21), refused]), Some(vec![]));
        let rejected = (at(22), Err(HostUnreachable.into()));
        assert_eq!(open_ports(vec![rejected]), Some(vec![]));
        let open = open_ports(vec![(at(21), Ok(true)), (at(22), Ok(false))]);
        assert_eq!(open, Some(vec![at(21)]));
    }
}
