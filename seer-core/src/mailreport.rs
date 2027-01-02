//! Readers for the two reports mailbox providers send a domain: DMARC
//! aggregate reports (RFC 7489 appendix C, XML) and SMTP TLS reports
//! (RFC 8460, JSON).
//!
//! `posture` checks that a domain *asks* for these reports; this module
//! reads what comes back. [`parse_mail_report`] takes one file's bytes —
//! plain or gzipped, the form they are mailed in — and tells the two
//! formats apart by their first byte. [`summarize`] folds any number of
//! parsed files into one [`MailReportSummary`]: message totals, and the
//! sources failing DMARC ranked by volume, which is the list that answers
//! "who is sending as us and failing".
//!
//! Nothing here touches the network. The input is untrusted: decompression
//! stops at `MAX_REPORT_BYTES`, the XML parser refuses DTDs (so no
//! entity expansion), and a zip archive is refused with a message rather
//! than read.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{Result, SeerError};

/// One report after decompression, at most.
pub const MAX_REPORT_BYTES: usize = 20 * 1024 * 1024;

/// The failing sources kept in a summary.
const TOP_SOURCES: usize = 20;

/// One row of a DMARC aggregate report: a sending address and how its
/// mail fared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcSource {
    pub source_ip: String,
    pub count: u64,
    /// What the receiver did: `none`, `quarantine` or `reject`.
    pub disposition: String,
    /// DKIM passed and aligned with the From domain.
    pub dkim_aligned: bool,
    /// SPF passed and aligned with the From domain.
    pub spf_aligned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_from: Option<String>,
    /// The DKIM signing domains seen, each with its raw result
    /// (`example.com pass`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dkim: Vec<String>,
    /// The SPF domains checked, each with its raw result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spf: Vec<String>,
}

impl DmarcSource {
    /// DMARC passes when either mechanism passed aligned.
    pub fn passes(&self) -> bool {
        self.dkim_aligned || self.spf_aligned
    }
}

/// One DMARC aggregate report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcAggregate {
    /// The reporting organization (`google.com`).
    pub org: String,
    pub report_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begin: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
    /// The domain the report is about.
    pub domain: String,
    /// The policy the reporter saw published (`reject`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub messages: u64,
    pub passing: u64,
    pub failing: u64,
    /// Failing sources first, each group by volume.
    pub sources: Vec<DmarcSource>,
}

/// One failure line of a TLS report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRptFailure {
    /// RFC 8460 §4.3 result type (`certificate-expired`, `starttls-not-supported`).
    pub result_type: String,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sending_mta_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiving_mx: Option<String>,
}

/// One policy's results inside a TLS report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRptPolicyResult {
    /// `sts`, `tlsa` or `no-policy-found`.
    pub policy_type: String,
    pub policy_domain: String,
    pub successful: u64,
    pub failed: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<TlsRptFailure>,
}

/// One SMTP TLS report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsReport {
    pub org: String,
    pub report_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begin: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
    pub successful: u64,
    pub failed: u64,
    pub policies: Vec<TlsRptPolicyResult>,
}

/// A parsed report of either kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MailReport {
    Dmarc(DmarcAggregate),
    TlsRpt(TlsReport),
}

/// One input file: its report, or why it could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailReportFile {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<MailReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A source failing DMARC, summed over every report read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailingSource {
    pub source_ip: String,
    pub count: u64,
    /// The From domains it used.
    pub header_from: Vec<String>,
    /// The reporters that saw it.
    pub reporters: Vec<String>,
}

/// Every file read, and the totals across them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailReportSummary {
    pub files: Vec<MailReportFile>,
    pub dmarc_reports: usize,
    pub dmarc_messages: u64,
    pub dmarc_failing: u64,
    pub tls_reports: usize,
    pub tls_successful: u64,
    pub tls_failed: u64,
    /// The sources failing DMARC, most messages first (the top 20).
    pub failing_sources: Vec<FailingSource>,
    /// TLS failure types with their session counts, most first.
    pub tls_failure_types: Vec<(String, u64)>,
}

impl MailReportSummary {
    /// True when any file could not be read.
    pub fn has_errors(&self) -> bool {
        // A duplicate keeps its report beside its note: it was read.
        self.files
            .iter()
            .any(|f| f.error.is_some() && f.report.is_none())
    }
}

fn invalid(message: impl Into<String>) -> SeerError {
    SeerError::InvalidInput(message.into())
}

/// Parses one report file: DMARC aggregate XML or TLS-RPT JSON, plain or
/// gzipped.
///
/// # Errors
/// For a zip archive, input over [`MAX_REPORT_BYTES`] once decompressed,
/// or content that is neither report format.
pub fn parse_mail_report(bytes: &[u8]) -> Result<MailReport> {
    if bytes.starts_with(b"PK") {
        return Err(invalid(
            "zip archives are not read; extract the report and pass the .xml or .json file",
        ));
    }
    let inflated;
    let bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(bytes)
            .take(MAX_REPORT_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| invalid(format!("the gzip data could not be read: {e}")))?;
        inflated = out;
        &inflated[..]
    } else {
        bytes
    };
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(invalid(format!(
            "the report is larger than {} MiB",
            MAX_REPORT_BYTES / (1024 * 1024)
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("the report is not UTF-8 text"))?;
    // The parsers get what the sniff read: an XML declaration must be at
    // byte 0, so a BOM or a leading blank line would refuse the report.
    let text = text.trim_start_matches('\u{feff}').trim_start();
    match text.chars().next() {
        Some('<') => parse_dmarc(text).map(MailReport::Dmarc),
        Some('{') => parse_tls_rpt(text).map(MailReport::TlsRpt),
        _ => Err(invalid(
            "not a DMARC aggregate report (XML) or an SMTP TLS report (JSON)",
        )),
    }
}

/// The trimmed text of `node`'s first child element named `name`.
fn child_text<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|c| c.has_tag_name(name))
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children().find(|c| c.has_tag_name(name))
}

/// A Unix-seconds element as a timestamp.
fn epoch(text: Option<&str>) -> Option<Timestamp> {
    Timestamp::from_second(text?.parse().ok()?).ok()
}

fn parse_dmarc(text: &str) -> Result<DmarcAggregate> {
    let doc = roxmltree::Document::parse(text)
        .map_err(|e| invalid(format!("the XML could not be parsed: {e}")))?;
    let root = doc.root_element();
    if !root.has_tag_name("feedback") {
        return Err(invalid(
            "the XML is not a DMARC aggregate report (no <feedback> root)",
        ));
    }
    let metadata = child(root, "report_metadata");
    let range = metadata.and_then(|m| child(m, "date_range"));
    let published = child(root, "policy_published");

    let mut sources = Vec::new();
    for record in root.children().filter(|c| c.has_tag_name("record")) {
        let Some(row) = child(record, "row") else {
            continue;
        };
        let evaluated = child(row, "policy_evaluated");
        let verdict = |name: &str| {
            evaluated
                .and_then(|e| child_text(e, name))
                .is_some_and(|v| v.eq_ignore_ascii_case("pass"))
        };
        let auth = child(record, "auth_results");
        let results = |mechanism: &str| -> Vec<String> {
            auth.into_iter()
                .flat_map(|a| a.children().filter(|c| c.has_tag_name(mechanism)))
                .filter_map(|r| {
                    Some(format!(
                        "{} {}",
                        child_text(r, "domain")?,
                        child_text(r, "result").unwrap_or("unknown")
                    ))
                })
                .collect()
        };
        sources.push(DmarcSource {
            source_ip: child_text(row, "source_ip")
                .unwrap_or("unknown")
                .to_string(),
            // A row without a count still stands for one message.
            count: child_text(row, "count")
                .and_then(|c| c.parse().ok())
                .unwrap_or(1),
            disposition: evaluated
                .and_then(|e| child_text(e, "disposition"))
                .unwrap_or("none")
                .to_ascii_lowercase(),
            dkim_aligned: verdict("dkim"),
            spf_aligned: verdict("spf"),
            header_from: child(record, "identifiers")
                .and_then(|i| child_text(i, "header_from"))
                .map(str::to_ascii_lowercase),
            dkim: results("dkim"),
            spf: results("spf"),
        });
    }
    sources.sort_by(|a, b| {
        a.passes()
            .cmp(&b.passes())
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.source_ip.cmp(&b.source_ip))
    });
    let total = |keep: fn(&DmarcSource) -> bool| -> u64 {
        saturating_sum(sources.iter().filter(|s| keep(s)).map(|s| s.count))
    };
    Ok(DmarcAggregate {
        org: metadata
            .and_then(|m| child_text(m, "org_name"))
            .unwrap_or("unknown")
            .to_string(),
        report_id: metadata
            .and_then(|m| child_text(m, "report_id"))
            .unwrap_or_default()
            .to_string(),
        begin: epoch(range.and_then(|r| child_text(r, "begin"))),
        end: epoch(range.and_then(|r| child_text(r, "end"))),
        domain: published
            .and_then(|p| child_text(p, "domain"))
            .unwrap_or("unknown")
            .to_ascii_lowercase(),
        policy: published
            .and_then(|p| child_text(p, "p"))
            .map(str::to_ascii_lowercase),
        messages: total(|_| true),
        passing: total(DmarcSource::passes),
        failing: total(|s| !s.passes()),
        sources,
    })
}

// --- TLS-RPT (RFC 8460 §4.4) -----------------------------------------------

#[derive(Deserialize)]
struct RawTlsReport {
    #[serde(rename = "organization-name", default)]
    organization_name: String,
    #[serde(rename = "report-id", default)]
    report_id: String,
    #[serde(rename = "date-range", default)]
    date_range: Option<RawDateRange>,
    #[serde(default)]
    policies: Vec<RawPolicyEntry>,
}

#[derive(Deserialize)]
struct RawDateRange {
    #[serde(rename = "start-datetime", default)]
    start: Option<String>,
    #[serde(rename = "end-datetime", default)]
    end: Option<String>,
}

#[derive(Deserialize)]
struct RawPolicyEntry {
    #[serde(default)]
    policy: RawPolicy,
    #[serde(default)]
    summary: RawSummary,
    #[serde(rename = "failure-details", default)]
    failure_details: Vec<RawFailure>,
}

#[derive(Deserialize, Default)]
struct RawPolicy {
    #[serde(rename = "policy-type", default)]
    policy_type: String,
    #[serde(rename = "policy-domain", default)]
    policy_domain: String,
}

#[derive(Deserialize, Default)]
struct RawSummary {
    #[serde(rename = "total-successful-session-count", default)]
    successful: u64,
    #[serde(rename = "total-failure-session-count", default)]
    failed: u64,
}

#[derive(Deserialize)]
struct RawFailure {
    #[serde(rename = "result-type", default)]
    result_type: String,
    #[serde(rename = "failed-session-count", default)]
    count: u64,
    #[serde(rename = "sending-mta-ip", default)]
    sending_mta_ip: Option<String>,
    #[serde(rename = "receiving-mx-hostname", default)]
    receiving_mx: Option<String>,
}

fn parse_tls_rpt(text: &str) -> Result<TlsReport> {
    let raw: RawTlsReport = serde_json::from_str(text)
        .map_err(|e| invalid(format!("the JSON is not an SMTP TLS report: {e}")))?;
    if raw.policies.is_empty() && raw.report_id.is_empty() {
        return Err(invalid(
            "the JSON is not an SMTP TLS report (no report-id or policies)",
        ));
    }
    let policies: Vec<TlsRptPolicyResult> = raw
        .policies
        .into_iter()
        .map(|p| TlsRptPolicyResult {
            policy_type: p.policy.policy_type,
            policy_domain: p.policy.policy_domain.to_ascii_lowercase(),
            successful: p.summary.successful,
            failed: p.summary.failed,
            failures: p
                .failure_details
                .into_iter()
                .map(|f| TlsRptFailure {
                    result_type: f.result_type,
                    count: f.count,
                    sending_mta_ip: f.sending_mta_ip,
                    receiving_mx: f.receiving_mx,
                })
                .collect(),
        })
        .collect();
    let when = |text: Option<String>| text.and_then(|t| t.parse::<Timestamp>().ok());
    let (begin, end) = raw
        .date_range
        .map(|r| (when(r.start), when(r.end)))
        .unwrap_or_default();
    Ok(TlsReport {
        org: raw.organization_name,
        report_id: raw.report_id,
        begin,
        end,
        successful: saturating_sum(policies.iter().map(|p| p.successful)),
        failed: saturating_sum(policies.iter().map(|p| p.failed)),
        policies,
    })
}

/// A total of counts read from a report, which may be any number at all.
fn saturating_sum(counts: impl Iterator<Item = u64>) -> u64 {
    counts.fold(0, u64::saturating_add)
}

/// Folds parsed files into totals. Pure.
///
/// A report seen before (same kind, reporter and report id: one report
/// mailed to two `rua=` addresses, or saved twice) is counted once; the
/// repeat keeps its report and gets `error: "duplicate of <file>"`.
pub fn summarize(mut files: Vec<MailReportFile>) -> MailReportSummary {
    let mut first_seen: HashMap<(bool, String, String), String> = HashMap::new();
    let mut repeats: HashSet<usize> = HashSet::new();
    for (index, file) in files.iter_mut().enumerate() {
        let key = match &file.report {
            Some(MailReport::Dmarc(r)) => (true, &r.org, &r.report_id),
            Some(MailReport::TlsRpt(r)) => (false, &r.org, &r.report_id),
            None => continue,
        };
        if key.2.is_empty() {
            continue;
        }
        let key = (key.0, key.1.clone(), key.2.clone());
        match first_seen.get(&key) {
            Some(first) => {
                file.error = Some(format!("duplicate of {first}"));
                repeats.insert(index);
            }
            None => {
                first_seen.insert(key, file.file.clone());
            }
        }
    }
    let mut summary = MailReportSummary {
        files: Vec::new(),
        dmarc_reports: 0,
        dmarc_messages: 0,
        dmarc_failing: 0,
        tls_reports: 0,
        tls_successful: 0,
        tls_failed: 0,
        failing_sources: Vec::new(),
        tls_failure_types: Vec::new(),
    };
    // Indexes over what was seen: a report can name hundreds of thousands of
    // sources, so finding each in the lists would take quadratic time.
    let mut source_index: HashMap<&str, usize> = HashMap::new();
    let mut seen_from: HashSet<(usize, &str)> = HashSet::new();
    let mut seen_reporter: HashSet<(usize, &str)> = HashSet::new();
    let mut failure_types: HashMap<&str, u64> = HashMap::new();
    for (_, file) in files
        .iter()
        .enumerate()
        .filter(|(i, _)| !repeats.contains(i))
    {
        match &file.report {
            Some(MailReport::Dmarc(report)) => {
                summary.dmarc_reports += 1;
                summary.dmarc_messages = summary.dmarc_messages.saturating_add(report.messages);
                summary.dmarc_failing = summary.dmarc_failing.saturating_add(report.failing);
                for source in report.sources.iter().filter(|s| !s.passes()) {
                    let index = *source_index
                        .entry(source.source_ip.as_str())
                        .or_insert_with(|| {
                            summary.failing_sources.push(FailingSource {
                                source_ip: source.source_ip.clone(),
                                count: 0,
                                header_from: Vec::new(),
                                reporters: Vec::new(),
                            });
                            summary.failing_sources.len() - 1
                        });
                    let entry = &mut summary.failing_sources[index];
                    entry.count = entry.count.saturating_add(source.count);
                    if let Some(from) = &source.header_from {
                        if seen_from.insert((index, from)) {
                            entry.header_from.push(from.clone());
                        }
                    }
                    if seen_reporter.insert((index, &report.org)) {
                        entry.reporters.push(report.org.clone());
                    }
                }
            }
            Some(MailReport::TlsRpt(report)) => {
                summary.tls_reports += 1;
                summary.tls_successful = summary.tls_successful.saturating_add(report.successful);
                summary.tls_failed = summary.tls_failed.saturating_add(report.failed);
                for failure in report.policies.iter().flat_map(|p| &p.failures) {
                    let count = failure_types
                        .entry(failure.result_type.as_str())
                        .or_insert(0);
                    *count = count.saturating_add(failure.count);
                }
            }
            None => {}
        }
    }
    summary.failing_sources.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.source_ip.cmp(&b.source_ip))
    });
    summary.failing_sources.truncate(TOP_SOURCES);
    summary.tls_failure_types = failure_types
        .into_iter()
        .map(|(t, n)| (t.to_string(), n))
        .collect();
    summary
        .tls_failure_types
        .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    summary.files = files;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    const DMARC: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <report_id>123456</report_id>
    <date_range><begin>1700000000</begin><end>1700086399</end></date_range>
  </report_metadata>
  <policy_published><domain>Example.COM</domain><p>reject</p></policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip><count>40</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><result>pass</result><selector>s1</selector></dkim>
      <spf><domain>bounce.example.net</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.7</source_ip><count>5</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><spf><domain>spoofer.test</domain><result>pass</result></spf></auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.3</source_ip><count>12</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
  </record>
</feedback>"#;

    const TLS: &str = r#"{
  "organization-name": "Example Mail",
  "date-range": {"start-datetime": "2024-01-01T00:00:00Z", "end-datetime": "2024-01-01T23:59:59Z"},
  "report-id": "tls-1",
  "policies": [{
    "policy": {"policy-type": "sts", "policy-domain": "Example.com"},
    "summary": {"total-successful-session-count": 100, "total-failure-session-count": 7},
    "failure-details": [
      {"result-type": "certificate-expired", "failed-session-count": 5,
       "sending-mta-ip": "192.0.2.1", "receiving-mx-hostname": "mx.example.com"},
      {"result-type": "starttls-not-supported", "failed-session-count": 2}
    ]
  }]
}"#;

    fn dmarc() -> DmarcAggregate {
        match parse_mail_report(DMARC.as_bytes()).unwrap() {
            MailReport::Dmarc(r) => r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_dmarc_report_is_totalled_with_failing_sources_first() {
        let r = dmarc();
        assert_eq!(r.org, "google.com");
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.policy.as_deref(), Some("reject"));
        assert_eq!(r.begin.unwrap().as_second(), 1_700_000_000);
        assert_eq!((r.messages, r.passing, r.failing), (57, 40, 17));
        let ips: Vec<&str> = r.sources.iter().map(|s| s.source_ip.as_str()).collect();
        assert_eq!(ips, vec!["198.51.100.3", "203.0.113.7", "192.0.2.10"]);
        // Aligned DKIM is enough; a raw SPF pass for another domain is not.
        assert!(r.sources[2].passes());
        assert_eq!(r.sources[1].spf, vec!["spoofer.test pass"]);
        assert!(!r.sources[1].passes());
    }

    /// Regression: the sniff skipped a leading blank line and the XML
    /// parser then refused the declaration it found past byte 0.
    #[test]
    fn a_blank_line_before_the_xml_declaration_is_accepted() {
        for text in [format!("\n{DMARC}"), format!("\u{feff} \r\n{DMARC}")] {
            assert!(matches!(
                parse_mail_report(text.as_bytes()),
                Ok(MailReport::Dmarc(_))
            ));
        }
    }

    #[test]
    fn a_tls_report_is_totalled() {
        let MailReport::TlsRpt(r) = parse_mail_report(TLS.as_bytes()).unwrap() else {
            panic!("not a TLS report");
        };
        assert_eq!(r.org, "Example Mail");
        assert_eq!((r.successful, r.failed), (100, 7));
        assert_eq!(r.policies[0].policy_domain, "example.com");
        assert_eq!(r.policies[0].failures.len(), 2);
        assert!(r.begin.is_some());
    }

    #[test]
    fn gzip_is_read_and_a_decompression_bomb_is_refused() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let gz = |bytes: &[u8]| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        };
        assert!(matches!(
            parse_mail_report(&gz(DMARC.as_bytes())),
            Ok(MailReport::Dmarc(_))
        ));
        // Regression (INT-15, third review): only the first gzip member was
        // read, so a report gzipped in two parts was cut short.
        let (head, tail) = TLS.as_bytes().split_at(TLS.len() / 2);
        let two_members = [gz(head), gz(tail)].concat();
        assert!(matches!(
            parse_mail_report(&two_members),
            Ok(MailReport::TlsRpt(_))
        ));
        let bomb = gz(&vec![b' '; MAX_REPORT_BYTES + 10]);
        assert!(bomb.len() < 1024 * 1024);
        let error = parse_mail_report(&bomb).unwrap_err().to_string();
        assert!(error.contains("larger than"), "{error}");
    }

    #[test]
    fn other_content_is_refused_with_a_reason() {
        let message = |bytes: &[u8]| parse_mail_report(bytes).unwrap_err().to_string();
        assert!(message(b"PK\x03\x04rest").contains("zip"));
        assert!(message(b"hello").contains("not a DMARC"));
        assert!(message(b"<html></html>").contains("no <feedback> root"));
        assert!(message(b"{\"a\": 1}").contains("not an SMTP TLS report"));
        assert!(message(&[0xff, 0xfe, 0x00]).contains("UTF-8"));
        // A DTD (entity expansion) is refused by the parser.
        let dtd = b"<!DOCTYPE f [<!ENTITY a \"aaaa\">]><feedback>&a;</feedback>";
        assert!(message(dtd).contains("could not be parsed"));
    }

    /// Regression: hostile counts overflowed the totals, and each source was
    /// looked for in a list of all the others.
    #[test]
    fn hostile_counts_saturate_and_many_sources_stay_quick() {
        let rows = |n: u32| -> String {
            (0..n)
                .map(|i| {
                    let ip = std::net::Ipv4Addr::from(i);
                    format!("<record><row><source_ip>{ip}</source_ip></row></record>")
                })
                .collect()
        };
        let huge = "<record><row><source_ip>x</source_ip><count>18446744073709551615</count></row></record>";
        let xml = format!("<feedback>{huge}{huge}{}</feedback>", rows(100_000));
        let report = parse_mail_report(xml.as_bytes()).unwrap();
        let file = MailReportFile {
            file: "a.xml".into(),
            report: Some(report),
            error: None,
        };
        let started = std::time::Instant::now();
        let s = summarize(vec![file.clone(), file]);
        // Quadratic took tens of seconds unoptimized.
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
        assert_eq!((s.dmarc_messages, s.dmarc_failing), (u64::MAX, u64::MAX));
        assert_eq!(s.failing_sources[0].count, u64::MAX);
    }

    #[test]
    fn a_summary_sums_failing_sources_across_reports() {
        let file = |name: &str, report: Option<MailReport>, error: Option<&str>| MailReportFile {
            file: name.into(),
            report,
            error: error.map(String::from),
        };
        let mut second = dmarc();
        second.org = "outlook.com".into();
        let tls = parse_mail_report(TLS.as_bytes()).unwrap();
        let s = summarize(vec![
            file("a.xml", Some(MailReport::Dmarc(dmarc())), None),
            file("b.xml", Some(MailReport::Dmarc(second)), None),
            file("c.json", Some(tls), None),
            file("d.txt", None, Some("not a report")),
        ]);
        assert_eq!(
            (s.dmarc_reports, s.dmarc_messages, s.dmarc_failing),
            (2, 114, 34)
        );
        assert_eq!((s.tls_reports, s.tls_successful, s.tls_failed), (1, 100, 7));
        assert!(s.has_errors());
        let top = &s.failing_sources[0];
        assert_eq!((top.source_ip.as_str(), top.count), ("198.51.100.3", 24));
        assert_eq!(top.reporters, vec!["google.com", "outlook.com"]);
        assert_eq!(s.failing_sources[1].header_from, vec!["example.com"]);
        assert_eq!(
            s.tls_failure_types[0],
            ("certificate-expired".to_string(), 5)
        );
    }

    /// Regression: a report given twice (two `rua=` addresses, or saved as
    /// `.xml` and `.xml.gz`) was counted twice.
    #[test]
    fn a_report_given_twice_is_counted_once() {
        let file = |name: &str, report: MailReport| MailReportFile {
            file: name.into(),
            report: Some(report),
            error: None,
        };
        let tls = parse_mail_report(TLS.as_bytes()).unwrap();
        let once = summarize(vec![file("a.xml", MailReport::Dmarc(dmarc()))]);
        let s = summarize(vec![
            file("a.xml", MailReport::Dmarc(dmarc())),
            file("a.xml.gz", MailReport::Dmarc(dmarc())),
            file("c.json", tls.clone()),
            file("d.json", tls),
        ]);
        assert_eq!(
            (s.dmarc_reports, s.dmarc_messages, s.dmarc_failing),
            (once.dmarc_reports, once.dmarc_messages, once.dmarc_failing)
        );
        assert_eq!(s.failing_sources, once.failing_sources);
        assert_eq!((s.tls_reports, s.tls_successful, s.tls_failed), (1, 100, 7));
        assert_eq!(s.files[1].error.as_deref(), Some("duplicate of a.xml"));
        assert_eq!(s.files[3].error.as_deref(), Some("duplicate of c.json"));
        assert!(s.files[1].report.is_some());
        assert!(!s.has_errors());
    }
}
