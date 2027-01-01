//! Exposed services on the host's addresses (`web.exposure`), from
//! Shodan's InternetDB: the ports, and the CVEs its banners suggest, that
//! Shodan's own weekly scans saw open. Nothing is sent to the host itself.
//!
//! Opt-in and third-party. InternetDB needs no key, but Shodan offers it
//! free for non-commercial use only (a product sold on top of it needs
//! their licence), so it is never on by default.
//!
//! Severity: a port in [`RISKY_PORTS`] (remote desktop, databases,
//! management planes) is Medium; reported CVEs are Medium and marked
//! unverified (they come from version banners); any other port besides
//! 80 and 443 is Info. An address InternetDB has no record of is clean.

use std::collections::BTreeSet;
use std::net::IpAddr;

use futures::future::BoxFuture;
use serde::Deserialize;

use super::{listed, AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dns::RecordType;
use crate::error::SeerError;
use crate::net::is_reserved_ip;

const W: Category = Category::Web;
const CHECK: &str = "web.exposure";
const BASE: &str = "https://internetdb.shodan.io";

/// At most this many of the host's addresses are looked up.
const MAX_ADDRESSES: usize = 4;
/// Items listed in a finding's evidence before the rest are counted.
const MAX_LISTED: usize = 8;

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(CHECK, W)],
    run,
    third_party: true,
    opt_in: Some("Ports and CVEs Shodan InternetDB has on file for the host's addresses (free for non-commercial use only)"),
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "web.exposure.risky-port",
    "web.exposure.cves",
    "web.exposure.other-ports",
];

/// Ports that should not face the Internet, with the service usually on
/// them. Sorted by port (test-enforced).
pub(crate) const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (135, "MS RPC"),
    (139, "NetBIOS"),
    (445, "SMB"),
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (2375, "Docker API"),
    (2379, "etcd"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (5984, "CouchDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (10250, "Kubelet"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];

/// One InternetDB record (`GET /<ip>`).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct HostRecord {
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub vulns: Vec<String>,
}

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        let mut addresses = Vec::new();
        for record_type in [RecordType::A, RecordType::AAAA] {
            match ctx.auditor.dns.resolve(ctx.host, record_type, None).await {
                Ok(records) => addresses.extend(records.iter().filter_map(|r| r.data.ip())),
                Err(e) => {
                    out.failed(CHECK, W, &e);
                    return out;
                }
            }
        }
        addresses.retain(|ip| !is_reserved_ip(*ip));
        addresses.dedup();
        if addresses.is_empty() {
            out.not_applicable(CHECK, W, "the host has no public address");
            return out;
        }
        let fetcher = ctx.auditor.fetcher();
        let mut records = Vec::new();
        for ip in addresses.into_iter().take(MAX_ADDRESSES) {
            match lookup(&fetcher, ip).await {
                Ok(record) => records.push((ip, record)),
                Err(e) => {
                    out.failed(CHECK, W, &e);
                    return out;
                }
            }
        }
        out.ran(CHECK, W, assess(ctx.host, &records));
        out
    })
}

/// InternetDB's record for `ip`; a 404 is "nothing seen", an empty record.
async fn lookup(
    fetcher: &crate::http::GuardedFetcher,
    ip: IpAddr,
) -> Result<HostRecord, SeerError> {
    let page = fetcher.get(&format!("{BASE}/{ip}")).await?;
    match page.head.status {
        200 => serde_json::from_str(&page.body)
            .map_err(|e| SeerError::HttpError(format!("InternetDB answered unreadably: {e}"))),
        404 => Ok(HostRecord::default()),
        status => Err(SeerError::HttpError(format!(
            "InternetDB answered HTTP {status}"
        ))),
    }
}

/// `CVE-<year>-<digits>`, nothing else.
fn is_cve_id(id: &str) -> bool {
    let mut parts = id.split('-');
    parts.next() == Some("CVE")
        && parts
            .next()
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|n| (4..=7).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none()
}

/// Maps the addresses' records to findings. Pure.
pub(crate) fn assess(host: &str, records: &[(IpAddr, HostRecord)]) -> Vec<Finding> {
    let mut risky = Vec::new();
    let mut risky_at = Vec::new();
    let mut other = Vec::new();
    let mut cves = BTreeSet::new();
    for (ip, record) in records {
        for port in &record.ports {
            match RISKY_PORTS.binary_search_by_key(port, |(p, _)| *p) {
                Ok(i) => {
                    risky.push(format!("{ip}:{port} ({})", RISKY_PORTS[i].1));
                    risky_at.push(format!("{ip}:{port}"));
                }
                Err(_) if ![80, 443].contains(port) => other.push(format!("{ip}:{port}")),
                Err(_) => {}
            }
        }
        // Remote text: keep only well-formed CVE ids.
        cves.extend(record.vulns.iter().filter(|v| is_cve_id(v)).cloned());
    }
    let new = |id, severity, title: &str| Finding::new(id, W, severity, host, title);
    let mut out = Vec::new();
    if !risky.is_empty() {
        out.push(
            new(
                "web.exposure.risky-port",
                Severity::Medium,
                "A remote-access, database or management port is open to the Internet",
            )
            .evidence(format!(
                "{} (Shodan InternetDB)",
                listed(&risky, MAX_LISTED, ", ")
            ))
            .subjects(risky_at)
            .fix("Close the port at the firewall, or allow only known addresses or a VPN."),
        );
    }
    if !cves.is_empty() {
        let cves: Vec<String> = cves.into_iter().collect();
        out.push(
            new(
                "web.exposure.cves",
                Severity::Medium,
                "Shodan lists known vulnerabilities for this host's software (unverified)",
            )
            .evidence(format!("{} (from version banners)", listed(&cves, MAX_LISTED, ", ")))
            .subjects(cves)
            .fix("Check the versions running and patch; banners can be stale or wrong, so confirm before acting."),
        );
    }
    if !other.is_empty() {
        out.push(
            new(
                "web.exposure.other-ports",
                Severity::Info,
                "Other ports are open besides 80 and 443",
            )
            .evidence(format!(
                "{} (Shodan InternetDB)",
                listed(&other, MAX_LISTED, ", ")
            )),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_ports_are_sorted_and_unique() {
        assert!(RISKY_PORTS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn ports_and_cves_map_to_findings() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let clean = HostRecord {
            ports: vec![80, 443],
            vulns: vec![],
        };
        assert!(assess("example.com", &[(ip, clean)]).is_empty());
        let record: HostRecord = serde_json::from_str(
            r#"{"cpes":[],"hostnames":[],"ip":"192.0.2.10","ports":[22,443,3389],"tags":[],
                "vulns":["CVE-2023-0002","CVE-2023-0001","<b>CVE-2023-9</b>"]}"#,
        )
        .unwrap();
        let f = assess("example.com", &[(ip, record)]);
        let ids: Vec<_> = f.iter().map(|f| f.id).collect();
        assert_eq!(
            ids,
            [
                "web.exposure.risky-port",
                "web.exposure.cves",
                "web.exposure.other-ports"
            ]
        );
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(
            f[0].evidence.as_deref(),
            Some("192.0.2.10:3389 (RDP) (Shodan InternetDB)")
        );
        assert_eq!(f[0].subjects, ["192.0.2.10:3389"]);
        assert_eq!(
            f[1].evidence.as_deref(),
            Some("CVE-2023-0001, CVE-2023-0002 (from version banners)")
        );
        // Regression: no subjects, so a baseline accepted every later CVE.
        assert_eq!(f[1].subjects, ["CVE-2023-0001", "CVE-2023-0002"]);
        assert_eq!(f[2].severity, Severity::Info);
        assert!(ids.iter().all(|id| IDS.contains(id)));
    }
}
