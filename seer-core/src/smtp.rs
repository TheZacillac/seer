//! SMTP transport security of a domain's mail hosts, as a sender sees it.
//!
//! [`SmtpProber::probe`] connects to each MX host on port 25, reads the
//! banner, sends `EHLO` and — when the host offers it — `STARTTLS`, then
//! inspects the certificate the host presents. It never sends `MAIL FROM`:
//! no message is offered and none can be delivered.
//!
//! What the host presents is then held against what the domain publishes:
//!
//! * the MTA-STS policy file (RFC 8461), fetched from
//!   `https://mta-sts.<domain>/.well-known/mta-sts.txt` when the domain has
//!   an `_mta-sts` record — is each MX host one the policy names? The fetch
//!   follows no redirect and wants `text/plain` (RFC 8461 §3.3), as senders
//!   do; a policy senders would not apply (or a policy host that is not
//!   there or refuses the connection) is a [`PolicyFault::Unusable`], and
//!   a fetch that failed in a way that says nothing about the domain (a
//!   timeout, a name lookup that failed on this side, a local no-route
//!   error) a [`PolicyFault::Unreadable`] (unknown).
//! * the host's `_25._tcp` TLSA records (RFC 7672) — does one match the
//!   certificate?
//!
//! Many networks block outbound port 25. A host that could not be reached
//! is [`SmtpState::Unreachable`], which says nothing about the host; it is
//! never reported as "no STARTTLS".
//!
//! Like the other probes, nothing here retries: each host is connected to
//! once (across its addresses, IPv4 first), under one connect deadline.
//! The policy fetch runs alongside the port-25 probes, not before them.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use aws_lc_rs::digest;
use futures::future::join_all;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::SeerConfig;
use crate::dns::{DnsResolver, RecordData, RecordType};
use crate::error::{ErrorCategory, Result, SeerError};
use crate::http::{GuardedFetcher, SendError};
use crate::net::{connect_any, is_reserved_ip, resolve_public_host, ConnectError};
use crate::posture::{
    lookup_email_posture, EmailPosture, MailExchangers, PostureVerdict, TlsaRecord,
};
use crate::tls::PresentedChain;
use crate::validation::normalize_domain;

/// The SMTP port mail is relayed on.
const SMTP_PORT: u16 = 25;
/// Mail hosts probed per domain, in preference order.
const MAX_HOSTS: usize = 5;
/// Longest wait for the TCP connection. Many networks silently drop port 25,
/// and the whole audit then waited out the full probe timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest reply line read (RFC 5321 allows 512 octets).
const MAX_LINE: usize = 1024;
/// Most lines read of one reply.
const MAX_REPLY_LINES: usize = 64;
/// The name given in `EHLO`. `.invalid` can never be a real host.
const EHLO_NAME: &str = "probe.seer.invalid";
/// Largest MTA-STS policy read (RFC 8461 §3.2 suggests 64 kB).
const MAX_POLICY_BYTES: usize = 64 * 1024;

/// What happened when a mail host was asked for `STARTTLS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SmtpState {
    /// The host upgraded the connection; `tls` describes the certificate.
    Starttls,
    /// The host answered and does not offer `STARTTLS`.
    NoStarttls,
    /// The host could not be reached on port 25 from here. Not a verdict.
    Unreachable,
    /// No usable answer: the name did not resolve to a public address, or
    /// the host did not speak SMTP as the probe expected.
    Failed,
}

impl SmtpState {
    /// The serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            SmtpState::Starttls => "starttls",
            SmtpState::NoStarttls => "no-starttls",
            SmtpState::Unreachable => "unreachable",
            SmtpState::Failed => "failed",
        }
    }
}

/// The certificate a mail host presented after `STARTTLS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpTls {
    /// Negotiated protocol version, e.g. `TLSv1.3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Untrusted text.
    pub subject: String,
    /// Untrusted text.
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_until_expiry: Option<i64>,
    /// Now is inside the certificate's validity window.
    pub date_valid: bool,
    /// The certificate names the MX host (RFC 6125). Chain trust is not
    /// verified, as in `seer ssl`.
    pub hostname_match: bool,
    /// Whether one of the host's `_25._tcp` TLSA records matches what was
    /// presented. `None` when the host has none, or only trust-anchor
    /// records whose anchor was not in the presented chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dane_match: Option<bool>,
    /// A DANE-EE (usage 3) record matched the leaf: that match is the
    /// authentication, whatever the certificate's names and dates say
    /// (RFC 7672 §3.1.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dane_ee_match: bool,
}

/// One mail host's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpHost {
    pub host: String,
    pub state: SmtpState,
    /// Why, for `unreachable` and `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The greeting line (untrusted text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<SmtpTls>,
    /// Whether the MTA-STS policy names this host. `None` without a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mta_sts_match: Option<bool>,
}

/// A domain's MTA-STS policy file (RFC 8461 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaStsFile {
    /// `enforce`, `testing` or `none`.
    pub mode: String,
    /// The `mx:` patterns, lowercase.
    pub mx: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

impl MtaStsFile {
    /// Parses a policy body. `None` unless it is `version: STSv1` with a
    /// mode. Pure.
    pub fn parse(body: &str) -> Option<Self> {
        let mut version = false;
        let mut mode = None;
        let mut mx = Vec::new();
        let mut max_age = None;
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "version" => version = value == "STSv1",
                "mode" => mode = Some(value.to_ascii_lowercase()),
                "mx" => mx.push(crate::dns::dns_name_key(value)),
                "max_age" => max_age = value.parse().ok(),
                _ => {}
            }
        }
        let mode = mode.filter(|m| matches!(m.as_str(), "enforce" | "testing" | "none"))?;
        version.then_some(Self { mode, mx, max_age })
    }

    /// Whether the policy names `host`: an exact name, or `*.example.com`
    /// for exactly one label in front (RFC 8461 §4.1).
    pub fn names(&self, host: &str) -> bool {
        let host = crate::dns::dns_name_key(host);
        self.mx
            .iter()
            .any(|pattern| match pattern.strip_prefix("*.") {
                Some(suffix) => host
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
                None => *pattern == host,
            })
    }

    /// The mode is `enforce`: senders refuse a host that fails the policy.
    pub fn enforced(&self) -> bool {
        self.mode == "enforce"
    }
}

/// Why a published MTA-STS policy (the `_mta-sts` record is there) could
/// not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum PolicyFault {
    /// The policy host answered, or refused, in a way senders would not
    /// accept: no policy is in force.
    Unusable { reason: String },
    /// The fetch failed in a way that says nothing about the domain (a
    /// timeout, a name lookup that failed on this side, a local no-route
    /// error): whether a policy is in force is not known.
    Unreadable { reason: String },
}

/// The SMTP view of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpReport {
    /// The checked domain (normalized).
    pub domain: String,
    /// The mail hosts probed, in MX preference order. Empty when the domain
    /// takes no mail or its MX set could not be read (see `notes`).
    pub hosts: Vec<SmtpHost>,
    /// The MTA-STS policy file, when the domain publishes a usable one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mta_sts: Option<MtaStsFile>,
    /// Why the policy file the domain advertises could not be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mta_sts_fault: Option<PolicyFault>,
    /// True when no host could be reached on port 25: the network this ran
    /// from most likely blocks it, and the report says nothing.
    pub blocked: bool,
    /// Advisory notes (hosts left out, lookups that failed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Probes mail hosts over SMTP. Build once and reuse.
#[derive(Debug, Clone)]
pub struct SmtpProber {
    dns: DnsResolver,
    timeout: Duration,
}

impl Default for SmtpProber {
    fn default() -> Self {
        Self::new()
    }
}

impl SmtpProber {
    /// A prober with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A prober using the configured resolver and the HTTP/TLS timeout
    /// (`timeouts.http_secs`), which bounds the connect, each reply and the
    /// handshake.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            timeout: config.http_timeout(),
        }
    }

    /// Points the prober's DNS at a test fixture.
    #[cfg(test)]
    pub(crate) fn with_dns(mut self, dns: DnsResolver) -> Self {
        self.dns = dns;
        self
    }

    /// Probes every mail host of `domain` (at most five).
    ///
    /// # Errors
    /// Only for a domain that fails normalization. A host that cannot be
    /// reached, or a lookup that fails, is reported inside the
    /// [`SmtpReport`].
    pub async fn probe(&self, domain: &str) -> Result<SmtpReport> {
        let domain = normalize_domain(domain)?;
        let posture = lookup_email_posture(&self.dns, &domain, None).await?;
        self.probe_with_posture(&domain, &posture).await
    }

    /// [`probe`](Self::probe) with the domain's email posture already looked
    /// up: the audit computes it once for both its email and SMTP checks, so
    /// the posture's queries (SPF walk, DMARC, BIMI, TLS-RPT, MX addresses)
    /// are not sent twice. Only the MX set, the `_mta-sts` verdict and the
    /// `_25._tcp` TLSA records are read from it.
    ///
    /// # Errors
    /// Only for a domain that fails normalization.
    pub(crate) async fn probe_with_posture(
        &self,
        domain: &str,
        posture: &EmailPosture,
    ) -> Result<SmtpReport> {
        let domain = normalize_domain(domain)?;
        let mut notes = Vec::new();
        let mut hosts: Vec<String> = match &posture.mx {
            MailExchangers::Hosts(hosts) => hosts.clone(),
            MailExchangers::Null => {
                notes.push("Null MX: the domain accepts no mail.".to_string());
                Vec::new()
            }
            MailExchangers::Absent => {
                notes.push("No MX records.".to_string());
                Vec::new()
            }
            MailExchangers::Unknown => {
                notes.push("The MX lookup failed.".to_string());
                Vec::new()
            }
        };
        if hosts.len() > MAX_HOSTS {
            notes.push(format!(
                "{} mail hosts; the first {MAX_HOSTS} were probed.",
                hosts.len()
            ));
            hosts.truncate(MAX_HOSTS);
        }

        // The policy fetch and the port-25 probes don't depend on each other
        // (the policy is matched against the hosts afterwards), so they run
        // together: a slow policy host no longer delays the probes.
        let policy = async {
            if posture.mta_sts.verdict == PostureVerdict::Present {
                Some(self.fetch_policy(&domain).await)
            } else {
                None
            }
        };
        let probes = join_all(hosts.iter().map(|host| async {
            let addrs = match resolve_public_host(host, SMTP_PORT).await {
                Ok(addrs) => addrs,
                Err(e) => {
                    return unanswered(host, SmtpState::Failed, e.sanitized_message());
                }
            };
            converse(host, &addrs, self.timeout, &posture.dane.records).await
        }));
        let (policy, mut hosts) = tokio::join!(policy, probes);
        let (mta_sts, mta_sts_fault) = match policy {
            Some(Ok(policy)) => (Some(policy), None),
            Some(Err(fault)) => {
                let (PolicyFault::Unusable { reason } | PolicyFault::Unreadable { reason }) =
                    &fault;
                notes.push(format!(
                    "The MTA-STS policy file could not be used: {reason}."
                ));
                (None, Some(fault))
            }
            None => (None, None),
        };
        if let Some(policy) = &mta_sts {
            for host in &mut hosts {
                host.mta_sts_match = Some(policy.names(&host.host));
            }
        }
        let blocked = !hosts.is_empty() && hosts.iter().all(|h| h.state == SmtpState::Unreachable);
        if blocked {
            notes.push(
                "No mail host could be reached on port 25. Many networks block it; this says \
                 nothing about the hosts."
                    .to_string(),
            );
        }
        Ok(SmtpReport {
            domain,
            hosts,
            mta_sts,
            mta_sts_fault,
            blocked,
            notes,
        })
    }

    /// Fetches and reads the MTA-STS policy as a sender would: no redirect
    /// followed (RFC 8461 §3.3).
    async fn fetch_policy(&self, domain: &str) -> std::result::Result<MtaStsFile, PolicyFault> {
        let host = format!("mta-sts.{domain}");
        let url = format!("https://{host}/.well-known/mta-sts.txt");
        let fetcher = GuardedFetcher::new()
            .with_timeout(self.timeout)
            .with_max_body(MAX_POLICY_BYTES)
            .without_redirects();
        match fetcher.get_traced(&url).await.result {
            Ok(response) => read_policy(
                response.head.status,
                response.head.header("content-type"),
                &response.body,
            ),
            Err(e) => Err(self.fetch_fault(&host, &e).await),
        }
    }

    /// Whose fault a failed policy fetch is. A policy host that does not
    /// exist, refuses the connection or fails the TLS handshake
    /// ([`SendError::Connect`]), or that resolves to a non-public address,
    /// is one senders could not use either. Anything else — a timeout, a
    /// name lookup that failed on this side, a local no-route error, a body
    /// read cut short — says nothing about the domain (unknown).
    async fn fetch_fault(&self, host: &str, error: &SendError) -> PolicyFault {
        let error = match error {
            SendError::Connect(_) => {
                return PolicyFault::Unusable {
                    reason: format!(
                        "{host} refused the connection, was unreachable or failed the TLS handshake"
                    ),
                }
            }
            SendError::Other(error) => error,
        };
        let reason = error.sanitized_message();
        if error.category() == ErrorCategory::Timeout {
            return PolicyFault::Unreadable { reason };
        }
        // The fetcher's SSRF guard reports a name that does not resolve, or
        // resolves to a private address, as a plain HTTP error: ask again,
        // and only an answer with no address, or a non-public one, is the
        // domain's.
        let (a, aaaa) = tokio::join!(
            self.dns.resolve(host, RecordType::A, None),
            self.dns.resolve(host, RecordType::AAAA, None),
        );
        let (Ok(a), Ok(aaaa)) = (a, aaaa) else {
            return PolicyFault::Unreadable { reason };
        };
        let addresses: Vec<IpAddr> = a
            .iter()
            .chain(&aaaa)
            .filter_map(|record| match &record.data {
                RecordData::A { address } | RecordData::AAAA { address } => address.parse().ok(),
                _ => None,
            })
            .collect();
        if addresses.is_empty() {
            PolicyFault::Unusable {
                reason: format!("{host} does not resolve"),
            }
        } else if addresses.iter().any(|ip| is_reserved_ip(*ip)) {
            PolicyFault::Unusable {
                reason: format!("{host} resolves to a non-public address"),
            }
        } else {
            PolicyFault::Unreadable { reason }
        }
    }
}

/// Reads a policy response the way RFC 8461 §3.3 tells senders to: a 200
/// (a redirect is not followed), `text/plain`, and a body that parses.
/// Pure.
fn read_policy(
    status: u16,
    content_type: Option<&str>,
    body: &str,
) -> std::result::Result<MtaStsFile, PolicyFault> {
    let unusable = |reason: String| Err(PolicyFault::Unusable { reason });
    if (300..400).contains(&status) {
        return unusable(format!(
            "HTTP {status}: the policy host redirects, and senders do not follow redirects"
        ));
    }
    if status != 200 {
        return unusable(format!("HTTP {status}"));
    }
    let media_type = content_type
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase());
    if media_type.as_deref() != Some("text/plain") {
        return unusable("the policy is not served as text/plain".to_string());
    }
    match MtaStsFile::parse(body) {
        Some(policy) => Ok(policy),
        None => unusable("the file is not an STSv1 policy with a valid mode".to_string()),
    }
}

fn unanswered(host: &str, state: SmtpState, detail: String) -> SmtpHost {
    SmtpHost {
        host: host.to_string(),
        state,
        detail: Some(detail),
        banner: None,
        tls: None,
        mta_sts_match: None,
    }
}

/// How many timeouts one host's whole conversation may take. Each read has
/// one of its own, but a host dripping lines would otherwise chain them.
const CONVERSATION_TIMEOUTS: u32 = 3;

/// One SMTP reply: the code and the text of each line.
struct Reply {
    code: u16,
    lines: Vec<String>,
}

/// Reads one (possibly multi-line) reply, each line bounded in length and
/// in time.
async fn read_reply(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
) -> std::result::Result<Reply, String> {
    let mut lines = Vec::new();
    loop {
        if lines.len() >= MAX_REPLY_LINES {
            return Err("reply too long".to_string());
        }
        let mut raw = Vec::new();
        let read = tokio::time::timeout(timeout, async {
            let mut limited = tokio::io::AsyncReadExt::take(&mut *reader, MAX_LINE as u64);
            limited.read_until(b'\n', &mut raw).await
        })
        .await
        .map_err(|_| "timed out waiting for a reply".to_string())?
        .map_err(|e| format!("read failed: {e}"))?;
        if read == 0 {
            return Err("connection closed".to_string());
        }
        if !raw.ends_with(b"\n") {
            return Err("reply line too long".to_string());
        }
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end_matches(['\r', '\n']);
        let (Some(code), Some(text)) = (line.get(..3), line.get(3..)) else {
            return Err("malformed reply".to_string());
        };
        let code: u16 = code.parse().map_err(|_| "malformed reply".to_string())?;
        let last = !text.starts_with('-');
        lines.push(text.get(1..).unwrap_or("").to_string());
        if last {
            return Ok(Reply { code, lines });
        }
    }
}

async fn send(
    reader: &mut BufReader<TcpStream>,
    command: &str,
    timeout: Duration,
) -> std::result::Result<(), String> {
    // One write: a command split across segments trips strict servers.
    let line = format!("{command}\r\n");
    tokio::time::timeout(timeout, reader.get_mut().write_all(line.as_bytes()))
        .await
        .map_err(|_| "timed out sending a command".to_string())?
        .map_err(|e| format!("write failed: {e}"))
}

/// The conversation with one host over its vetted `addrs`.
async fn converse(
    host: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
    tlsa: &[TlsaRecord],
) -> SmtpHost {
    let tcp = match connect_any(addrs, timeout.min(CONNECT_TIMEOUT), TcpStream::connect).await {
        Ok(tcp) => tcp,
        Err(ConnectError::TimedOut) => {
            return unanswered(host, SmtpState::Unreachable, "connection timed out".into());
        }
        Err(ConnectError::Io(e)) => {
            return unanswered(
                host,
                SmtpState::Unreachable,
                format!("connection failed: {e}"),
            );
        }
    };
    let mut reader = BufReader::new(tcp);
    let mut answer = unanswered(host, SmtpState::Failed, String::new());
    let conversation = async {
        let greeting = read_reply(&mut reader, timeout).await?;
        answer.banner = greeting.lines.first().cloned();
        if greeting.code != 220 {
            return Err(format!("greeting was {}", greeting.code));
        }
        send(&mut reader, &format!("EHLO {EHLO_NAME}"), timeout).await?;
        let hello = read_reply(&mut reader, timeout).await?;
        if hello.code != 250 {
            return Err(format!("EHLO answered {}", hello.code));
        }
        let offered = hello
            .lines
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case("STARTTLS"));
        if !offered {
            // Best effort: the host has its answer either way.
            let _ = send(&mut reader, "QUIT", timeout).await;
            return Ok(None);
        }
        send(&mut reader, "STARTTLS", timeout).await?;
        let go = read_reply(&mut reader, timeout).await?;
        if go.code != 220 {
            return Err(format!("STARTTLS answered {}", go.code));
        }
        // The host now waits for the ClientHello: nothing is buffered.
        let tcp = reader.into_inner();
        crate::tls::inspect_stream(host, tcp, timeout, SeerError::SslError)
            .await
            .map(Some)
            .map_err(|e| e.sanitized_message())
    };
    let budget = timeout.saturating_mul(CONVERSATION_TIMEOUTS);
    let outcome: std::result::Result<Option<PresentedChain>, String> =
        tokio::time::timeout(budget, conversation)
            .await
            .unwrap_or_else(|_| Err(format!("not done after {budget:?}")));
    match outcome {
        Ok(None) => {
            answer.state = SmtpState::NoStarttls;
            answer.detail = None;
        }
        Ok(Some(presented)) => match describe(host, &presented, tlsa) {
            Ok(tls) => {
                answer.state = SmtpState::Starttls;
                answer.detail = None;
                answer.tls = Some(tls);
            }
            Err(e) => answer.detail = Some(e),
        },
        Err(e) => answer.detail = Some(e),
    }
    answer
}

/// Projects the presented chain into the report. Pure.
fn describe(
    host: &str,
    presented: &PresentedChain,
    tlsa: &[TlsaRecord],
) -> std::result::Result<SmtpTls, String> {
    let (_, leaf) = X509Certificate::from_der(&presented.leaf)
        .map_err(|e| format!("unreadable certificate: {e}"))?;
    let now = Timestamp::now();
    let window = crate::tls::validity_window(&leaf);
    let dane = dane_match(host, presented, tlsa);
    Ok(SmtpTls {
        protocol: presented.protocol.clone(),
        subject: leaf.subject().to_string(),
        issuer: leaf.issuer().to_string(),
        valid_until: window.map(|(_, until)| until),
        days_until_expiry: window.map(|(_, until)| crate::dates::days_until(until, now)),
        date_valid: window.is_some_and(|(from, until)| now >= from && now <= until),
        hostname_match: crate::tls::cert_matches_host(&leaf, host),
        dane_match: dane.map(|(matched, _)| matched),
        dane_ee_match: dane.is_some_and(|(_, ee)| ee),
    })
}

/// Whether a TLSA record of `host`'s SMTP scope matches the presented
/// chain (RFC 6698 §2.1). End-entity records (usage 1, 3) are held against
/// the leaf, trust-anchor records (0, 2) against the rest of the chain.
/// Exact, SHA-256 and SHA-512 records are compared. The second value says
/// the match was a DANE-EE (usage 3) record's. Pure.
fn dane_match(host: &str, presented: &PresentedChain, tlsa: &[TlsaRecord]) -> Option<(bool, bool)> {
    let scope = format!("_25._tcp.{host}");
    let records: Vec<&TlsaRecord> = tlsa
        .iter()
        .filter(|r| r.scope.trim_end_matches('.').eq_ignore_ascii_case(&scope))
        .collect();
    if records.is_empty() {
        return None;
    }
    let matches = |record: &TlsaRecord, der: &[u8]| -> bool {
        let Ok((_, cert)) = X509Certificate::from_der(der) else {
            return false;
        };
        let selected: &[u8] = match record.selector {
            0 => der,
            1 => cert.public_key().raw,
            _ => return false,
        };
        let digest = match record.matching {
            0 => selected.to_vec(),
            1 => digest::digest(&digest::SHA256, selected).as_ref().to_vec(),
            2 => digest::digest(&digest::SHA512, selected).as_ref().to_vec(),
            _ => return false,
        };
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let published: String = record
            .cert_data
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        hex.eq_ignore_ascii_case(&published)
    };
    let mut end_entity = false;
    for record in &records {
        let hit = match record.cert_usage {
            1 | 3 => {
                end_entity = true;
                matches(record, &presented.leaf)
            }
            0 | 2 => presented.intermediates.iter().any(|c| matches(record, c)),
            _ => false,
        };
        if hit {
            return Some((true, record.cert_usage == 3));
        }
    }
    // A trust anchor is often left out of the chain: no match is not a
    // mismatch unless an end-entity record was there to compare.
    end_entity.then_some((false, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::test_support::{acceptor, cert, LEAF_DER};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    const TIMEOUT: Duration = Duration::from_secs(5);

    /// A one-connection SMTP server: greets, answers `EHLO` with
    /// `capabilities`, and upgrades on `STARTTLS` when `starttls`.
    async fn smtp_server(capabilities: &'static [&'static str], starttls: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(b"220 mx.chain.test ESMTP ready\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 512];
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"EHLO probe.seer.invalid\r\n"));
            let mut reply = String::from("250-mx.chain.test\r\n");
            for (i, cap) in capabilities.iter().enumerate() {
                let sep = if i + 1 == capabilities.len() {
                    ' '
                } else {
                    '-'
                };
                reply.push_str(&format!("250{sep}{cap}\r\n"));
            }
            tcp.write_all(reply.as_bytes()).await.unwrap();
            let n = tcp.read(&mut buf).await.unwrap();
            if !starttls {
                assert!(buf[..n].starts_with(b"QUIT"));
                return;
            }
            assert!(buf[..n].starts_with(b"STARTTLS\r\n"));
            tcp.write_all(b"220 go ahead\r\n").await.unwrap();
            let _ = acceptor(&[LEAF_DER]).accept(tcp).await;
        });
        addr
    }

    #[tokio::test]
    async fn a_host_offering_starttls_is_upgraded_and_its_certificate_read() {
        let addr = smtp_server(&["PIPELINING", "starttls", "8BITMIME"], true).await;
        let host = converse("chain.test", &[addr], TIMEOUT, &[]).await;
        assert_eq!(host.state, SmtpState::Starttls, "{host:?}");
        assert_eq!(host.banner.as_deref(), Some("mx.chain.test ESMTP ready"));
        let tls = host.tls.expect("certificate");
        assert!(tls.hostname_match && tls.date_valid);
        assert!(tls.subject.contains("chain.test"));
        assert_eq!(tls.dane_match, None);
    }

    #[tokio::test]
    async fn a_host_without_starttls_is_reported_as_such() {
        let addr = smtp_server(&["PIPELINING", "8BITMIME"], false).await;
        let host = converse("chain.test", &[addr], TIMEOUT, &[]).await;
        assert_eq!(host.state, SmtpState::NoStarttls);
        assert!(host.tls.is_none() && host.detail.is_none());
    }

    #[tokio::test]
    async fn a_closed_port_is_unreachable_not_a_verdict() {
        // Bind, note the port, and drop the listener: nothing answers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let host = converse("chain.test", &[addr], TIMEOUT, &[]).await;
        assert_eq!(host.state, SmtpState::Unreachable);
        assert!(host.detail.is_some());
    }

    #[tokio::test]
    async fn a_host_that_does_not_speak_smtp_fails_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = tcp.write_all(b"554 go away\r\n").await;
        });
        let host = converse("chain.test", &[addr], TIMEOUT, &[]).await;
        assert_eq!(host.state, SmtpState::Failed);
        assert_eq!(host.detail.as_deref(), Some("greeting was 554"));
    }

    /// Regression: each reply line had a timeout of its own, so a host that
    /// dripped lines held the probe for minutes.
    #[tokio::test]
    async fn a_dripping_host_is_bounded_by_one_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            while tcp.write_all(b"220-still here\r\n").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let started = std::time::Instant::now();
        let host = converse("chain.test", &[addr], Duration::from_millis(300), &[]).await;
        assert_eq!(host.state, SmtpState::Failed);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn tlsa(usage: u8, selector: u8, matching: u8, data: &str) -> TlsaRecord {
        TlsaRecord {
            scope: "_25._tcp.chain.test".to_string(),
            cert_usage: usage,
            selector,
            matching,
            cert_data: data.to_string(),
        }
    }

    #[test]
    fn tlsa_records_are_held_against_the_presented_certificate() {
        let leaf = cert(LEAF_DER);
        let presented = PresentedChain {
            leaf: leaf.clone(),
            intermediates: vec![],
            protocol: None,
            ocsp_stapled: false,
            ocsp_response: None,
        };
        let hex = |d: digest::Digest| -> String {
            d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
        };
        let sha256 = |bytes: &[u8]| hex(digest::digest(&digest::SHA256, bytes));
        let sha512 = |bytes: &[u8]| hex(digest::digest(&digest::SHA512, bytes));
        let (_, parsed) = X509Certificate::from_der(&leaf).unwrap();
        let spki = sha256(parsed.public_key().raw);
        let full = sha256(&leaf);

        // DANE-EE over the key (3 1 1), the common form; case-insensitive.
        let good = [tlsa(3, 1, 1, &spki.to_uppercase())];
        assert_eq!(
            dane_match("chain.test", &presented, &good),
            Some((true, true))
        );
        // Over the whole certificate (3 0 1).
        let whole = [tlsa(3, 0, 1, &full)];
        assert_eq!(
            dane_match("chain.test", &presented, &whole),
            Some((true, true))
        );
        // A record for another key: a mismatch senders act on.
        let stale = [tlsa(3, 1, 1, &"00".repeat(32))];
        assert_eq!(
            dane_match("chain.test", &presented, &stale),
            Some((false, false))
        );
        // One good record among stale ones is enough (key rollover).
        let rollover = [tlsa(3, 1, 1, &"00".repeat(32)), tlsa(3, 1, 1, &spki)];
        assert_eq!(
            dane_match("chain.test", &presented, &rollover),
            Some((true, true))
        );
        // Only a trust-anchor record, anchor not presented: not known.
        let anchor = [tlsa(2, 1, 1, &"00".repeat(32))];
        assert_eq!(dane_match("chain.test", &presented, &anchor), None);
        // SHA-512 (3 1 2): checked too (it was skipped as unknown).
        let spki512 = sha512(parsed.public_key().raw);
        let good512 = [tlsa(3, 1, 2, &spki512)];
        assert_eq!(
            dane_match("chain.test", &presented, &good512),
            Some((true, true))
        );
        let stale512 = [tlsa(3, 1, 2, &"00".repeat(64))];
        assert_eq!(
            dane_match("chain.test", &presented, &stale512),
            Some((false, false))
        );
        // PKIX-EE (1 1 1) matches, but is not DANE-EE.
        let pkix = [tlsa(1, 1, 1, &spki)];
        assert_eq!(
            dane_match("chain.test", &presented, &pkix),
            Some((true, false))
        );
        // Records of another host do not apply.
        assert_eq!(dane_match("other.test", &presented, &good), None);
    }

    /// Regression: a name lookup that failed on the auditing side made the
    /// domain's MTA-STS policy "unusable", a Medium finding. And the
    /// fetcher's SSRF guard wraps a missing or private policy host in a
    /// plain `HttpError`, so a policy host that is not there was "unknown".
    #[tokio::test]
    async fn only_a_policy_host_that_is_not_there_is_the_domains_fault() {
        use crate::dns::test_support::{
            a_rdata, mock_dns_resolver_default, spawn_mock_dns_fn, MockReply,
        };
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::RecordType as WireType;
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("mta-sts.flaky.test", _) => MockReply::Rcode(ResponseCode::ServFail),
            ("mta-sts.private.test", WireType::A) => {
                MockReply::Answer(vec![a_rdata([10, 0, 0, 1])])
            }
            ("mta-sts.up.test", WireType::A) => {
                MockReply::Answer(vec![a_rdata([93, 184, 216, 34])])
            }
            ("mta-sts.private.test" | "mta-sts.up.test", _) => MockReply::NoData,
            _ => MockReply::NxDomain,
        })
        .await;
        let prober = SmtpProber::new().with_dns(mock_dns_resolver_default(port));
        // What `GuardedFetcher` returns when its guard refuses the host.
        let guard_refused = || {
            SendError::Other(SeerError::HttpError(
                "DNS error: DNS resolution failed for the host".into(),
            ))
        };
        let fault = |host: &'static str, error: SendError| {
            let prober = &prober;
            async move { prober.fetch_fault(host, &error).await }
        };
        assert!(matches!(
            fault("mta-sts.flaky.test", guard_refused()).await,
            PolicyFault::Unreadable { .. }
        ));
        assert!(matches!(
            fault("mta-sts.gone.test", guard_refused()).await,
            PolicyFault::Unusable { .. }
        ));
        assert!(matches!(
            fault("mta-sts.private.test", guard_refused()).await,
            PolicyFault::Unusable { .. }
        ));
        assert!(matches!(
            fault("mta-sts.up.test", guard_refused()).await,
            PolicyFault::Unreadable { .. }
        ));
        assert!(matches!(
            fault(
                "mta-sts.gone.test",
                SendError::Other(SeerError::Timeout("x".into()))
            )
            .await,
            PolicyFault::Unreadable { .. }
        ));
        assert!(matches!(
            fault(
                "mta-sts.bad.test",
                SendError::Connect(SeerError::HttpError("x".into()))
            )
            .await,
            PolicyFault::Unusable { .. }
        ));
        // A local failure against a host that does resolve stays unknown.
        for error in [
            SeerError::HttpError("No route to host (os error 65)".into()),
            SeerError::HttpError("body chunk: connection reset".into()),
        ] {
            assert!(matches!(
                fault("mta-sts.up.test", SendError::Other(error)).await,
                PolicyFault::Unreadable { .. }
            ));
        }
    }

    #[test]
    fn a_policy_is_read_only_as_senders_read_it() {
        const BODY: &str = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n";
        assert!(read_policy(200, Some("text/plain; charset=utf-8"), BODY).is_ok());
        assert!(read_policy(200, Some("TEXT/PLAIN"), BODY).is_ok());
        for (status, content_type, body) in [
            (301, Some("text/plain"), BODY),
            (404, Some("text/plain"), BODY),
            (200, Some("text/html"), BODY),
            (200, None, BODY),
            (200, Some("text/plain"), "<html>parked</html>"),
        ] {
            assert!(
                matches!(
                    read_policy(status, content_type, body),
                    Err(PolicyFault::Unusable { .. })
                ),
                "{status} {content_type:?} {body:?}"
            );
        }
    }

    #[test]
    fn the_policy_file_is_parsed_and_matched_by_label() {
        let policy = MtaStsFile::parse(
            "version: STSv1\r\nmode: Enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.net.\r\nmax_age: 604800\r\n",
        )
        .expect("policy");
        assert!(policy.enforced());
        assert_eq!(policy.max_age, Some(604_800));
        assert!(policy.names("mail.example.com"));
        assert!(policy.names("A.mx.example.net."));
        // A wildcard stands for one label, not two and not none.
        assert!(!policy.names("a.b.mx.example.net"));
        assert!(!policy.names("mx.example.net"));
        assert!(!policy.names("evil.example.com"));

        // Not a policy: no version, or a mode nobody defined.
        assert_eq!(MtaStsFile::parse("mode: enforce\nmx: a.example\n"), None);
        assert_eq!(MtaStsFile::parse("version: STSv1\nmode: strict\n"), None);
        assert_eq!(MtaStsFile::parse("<html>not found</html>"), None);
    }
}
