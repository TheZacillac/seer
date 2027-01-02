//! Bulk results as CSV: one layout per bulk operation (the columns between
//! `success` and `duration_ms`, the trailing ones, and the cell builder),
//! formula-guarded text cells, and the header `seer bulk --help` documents.

use jiff::Timestamp;
use seer_core::bulk::{BulkOperation, BulkResult, BulkResultData};

/// Renders bulk results as CSV: `domain,success,<op columns>,duration_ms,
/// <trailing op columns>,error`. Text cells are formula-guarded via
/// [`escape_csv_field`]; numbers, dates, and fixed vocabularies are not, so
/// e.g. a negative `ssl_days_remaining` stays a number in spreadsheets.
pub fn bulk_results_to_csv(results: &[BulkResult], operation: &str) -> String {
    let (columns, trailing, cells_of) = csv_layout(operation);
    let (width, trailing_width) = (column_count(columns), column_count(trailing));

    let mut csv = bulk_csv_header(operation);
    csv.push('\n');

    for result in results {
        // Failed rows (no data) keep every op column, just empty.
        let mut cells = result
            .data
            .as_ref()
            .and_then(|data| cells_of(&result.operation, data))
            .unwrap_or_else(|| vec![String::new(); width + trailing_width]);
        debug_assert_eq!(
            cells.len(),
            width + trailing_width,
            "{operation} CSV cells out of step with its header"
        );
        let after_duration = cells.split_off(width);
        let row: Vec<String> = [
            escape_csv_field(result.operation.domain()),
            result.success.to_string(),
        ]
        .into_iter()
        .chain(cells)
        .chain([result.duration_ms.to_string()])
        .chain(after_duration)
        .chain([escape_csv_field(result.error.as_deref().unwrap_or(""))])
        .collect();
        csv.push_str(&row.join(","));
        csv.push('\n');
    }

    csv
}

/// The CSV header line (no newline) [`bulk_results_to_csv`] writes for
/// `operation` — also the header lines of `seer bulk --help`'s examples.
pub fn bulk_csv_header(operation: &str) -> String {
    let (columns, trailing, _) = csv_layout(operation);
    let header = [
        "domain",
        "success",
        columns,
        "duration_ms",
        trailing,
        "error",
    ];
    let header: Vec<&str> = header.into_iter().filter(|c| !c.is_empty()).collect();
    header.join(",")
}

/// Cell values for one result's data (and the operation it answers) — the
/// op's columns, then its trailing columns — or `None` when the data is not
/// that op's shape.
type CsvCells = fn(&BulkOperation, &BulkResultData) -> Option<Vec<String>>;

/// One bulk operation's CSV layout: the columns between `success` and
/// `duration_ms`, the trailing ones between `duration_ms` and `error`, and
/// the cell builder. Each `ops::BULK_OPS` row carries one.
#[derive(Clone, Copy)]
pub struct CsvLayout {
    columns: &'static str,
    trailing: &'static str,
    cells: CsvCells,
}

/// Shared by the lookup/whois/rdap layouts.
const REGISTRATION_COLUMNS: &str = "registrar,created,expires,updated";

pub(crate) const STATUS: CsvLayout = CsvLayout {
    columns: "http_status,http_status_text,title,ssl_issuer,ssl_valid_until,ssl_days_remaining,\
             domain_expires,domain_days_remaining,registrar,dns_resolves,dns_a_records,\
             dns_aaaa_records,dns_cname,dns_nameservers",
    trailing: "",
    cells: status_cells,
};

/// lookup/whois/rdap put `availability_verdict` after `duration_ms` (it was
/// appended later); it stays there so existing spreadsheets keep lining up.
pub(crate) const REGISTRATION: CsvLayout = CsvLayout {
    columns: REGISTRATION_COLUMNS,
    trailing: "availability_verdict",
    cells: registration_cells,
};

pub(crate) const DNS: CsvLayout = CsvLayout {
    columns: "record_type,records",
    trailing: "",
    cells: dns_cells,
};

pub(crate) const AVAIL: CsvLayout = CsvLayout {
    columns: "available,confidence,method,details",
    trailing: "",
    cells: avail_cells,
};

pub(crate) const PROPAGATION: CsvLayout = CsvLayout {
    columns: "propagation_pct,servers_total,servers_responded",
    trailing: "",
    cells: propagation_cells,
};

pub(crate) const INFO: CsvLayout = CsvLayout {
    columns: "source,registrar,registrant,organization,created,expires,updated,nameservers,status,\
             dnssec,registrant_email,registrant_phone,registrant_address,registrant_country,\
             admin_name,admin_organization,admin_email,admin_phone,tech_name,tech_organization,\
             tech_email,tech_phone,whois_server,rdap_url,registrar_abuse_email,\
             registrar_abuse_phone,registrar_iana_id,registrar_url,days_until_expiration,\
             domain_age_days,expiry_status,availability_verdict",
    trailing: "",
    cells: info_cells,
};

pub(crate) const SSL: CsvLayout = CsvLayout {
    columns: "subject,issuer,valid_from,valid_until,days_remaining,signature_algorithm,key_type,\
             key_bits,chain_length,san_count,sans,protocol_version,is_valid",
    trailing: "",
    cells: ssl_cells,
};

pub(crate) const POSTURE: CsvLayout = CsvLayout {
    columns: "spf_verdict,spf_all_qualifier,dmarc_verdict,dmarc_policy,mta_sts_verdict,\
             bimi_verdict,dane_verdict,notes",
    trailing: "",
    cells: posture_cells,
};

pub(crate) const CONFUSABLES: CsvLayout = CsvLayout {
    columns: "candidates_generated,candidates_checked,registered_count,registered",
    trailing: "",
    cells: confusables_cells,
};

pub(crate) const CAA: CsvLayout = CsvLayout {
    columns: "has_policy,effective_domain,issue,issuewild,iodef,wildcard_note",
    trailing: "",
    cells: caa_cells,
};

pub(crate) const BLOCKLIST: CsvLayout = CsvLayout {
    columns: "listed,targets,lists_checked,lists_unavailable,listings",
    trailing: "",
    cells: blocklist_cells,
};

pub(crate) const ROUTING: CsvLayout = CsvLayout {
    columns: "addresses,asns,rpki_valid,rpki_invalid,rpki_not_found,rpki_unknown,invalid_routes",
    trailing: "",
    cells: routing_cells,
};

pub(crate) const AUDIT: CsvLayout = CsvLayout {
    columns: "grade,score,passed,complete,critical,high,medium,low,info,findings",
    trailing: "",
    cells: audit_cells,
};

/// The layout of `operation` (a name or alias in `ops::BULK_OPS`); an
/// unknown name has no op columns.
fn csv_layout(operation: &str) -> (&'static str, &'static str, CsvCells) {
    match crate::ops::find_bulk_op(operation) {
        Some(op) => (op.csv.columns, op.csv.trailing, op.csv.cells),
        None => ("", "", |_, _| None),
    }
}

fn column_count(columns: &str) -> usize {
    if columns.is_empty() {
        0
    } else {
        columns.split(',').count()
    }
}

/// A formula-guarded text cell (empty when absent).
fn text(value: Option<&str>) -> String {
    escape_csv_field(value.unwrap_or(""))
}

/// An unescaped cell for numbers, booleans, and fixed vocabularies.
fn plain<T: ToString>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

/// A `YYYY-MM-DD` date cell (empty when unknown).
fn ymd(date: Option<Timestamp>) -> String {
    plain(date.map(seer_core::output::ymd))
}

fn status_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Status(s) = data else {
        return None;
    };
    let cert = s.certificate.as_ref();
    let expiry = s.domain_expiration.as_ref();
    let dns = s.dns_resolution.as_ref();
    Some(vec![
        plain(s.http_status),
        text(s.http_status_text.as_deref()),
        text(s.title.as_deref()),
        text(cert.map(|c| c.issuer.as_str())),
        ymd(cert.map(|c| c.valid_until)),
        plain(cert.map(|c| c.days_until_expiry)),
        ymd(expiry.map(|d| d.expiration_date)),
        plain(expiry.map(|d| d.days_until_expiry)),
        text(expiry.and_then(|d| d.registrar.as_deref())),
        plain(dns.map(|d| d.resolves)),
        text(dns.map(|d| d.a_records.join(";")).as_deref()),
        text(dns.map(|d| d.aaaa_records.join(";")).as_deref()),
        text(dns.and_then(|d| d.cname_target.as_deref())),
        text(dns.map(|d| d.nameservers.join(";")).as_deref()),
    ])
}

/// `registrar,created,expires,updated` + trailing `availability_verdict`,
/// from a smart lookup (whichever source answered) or a direct WHOIS/RDAP
/// query.
fn registration_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    use seer_core::LookupResult;
    let (registrar, dates, verdict) = match data {
        BulkResultData::Lookup(LookupResult::Rdap { data: r, .. }) | BulkResultData::Rdap(r) => (
            r.get_registrar(),
            [r.creation_date(), r.expiration_date(), r.last_updated()],
            "",
        ),
        BulkResultData::Lookup(LookupResult::Whois { data: w, .. }) | BulkResultData::Whois(w) => (
            w.registrar.clone(),
            [w.creation_date, w.expiration_date, w.updated_date],
            "",
        ),
        BulkResultData::Lookup(LookupResult::Available { data, .. }) => {
            (None, [None; 3], data.verdict())
        }
        _ => return None,
    };
    let mut cells = vec![text(registrar.as_deref())];
    cells.extend(dates.map(ymd));
    cells.push(escape_csv_field(verdict));
    Some(cells)
}

fn dns_cells(op: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Dns(records) = data else {
        return None;
    };
    let values: Vec<String> = records
        .iter()
        .map(seer_core::DnsRecord::format_short)
        .collect();
    // The queried type, so an empty answer keeps it too.
    let queried = match op {
        BulkOperation::Dns { record_type, .. } => Some(*record_type),
        _ => None,
    };
    Some(vec![
        plain(queried.or(records.first().map(|r| r.record_type))),
        escape_csv_field(&values.join("; ")),
    ])
}

fn propagation_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Propagation(p) = data else {
        return None;
    };
    // Core's figure verbatim: the share of ALL servers agreeing with the
    // consensus (what human/markdown show), not the response rate.
    Some(vec![
        format!("{:.1}", p.propagation_percentage),
        p.servers_checked.to_string(),
        p.servers_responding.to_string(),
    ])
}

fn avail_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Avail(a) = data else {
        return None;
    };
    Some(vec![
        a.available.to_string(),
        a.confidence.clone(),
        a.method.clone(),
        text(a.details.as_deref()),
    ])
}

fn info_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Info(info) = data else {
        return None;
    };
    Some(vec![
        info.source.to_string(), // Display matches the lowercase JSON form
        text(info.registrar.as_deref()),
        text(info.registrant.as_deref()),
        text(info.organization.as_deref()),
        ymd(info.creation_date),
        ymd(info.expiration_date),
        ymd(info.updated_date),
        escape_csv_field(&info.nameservers.join(";")),
        escape_csv_field(&info.status.join(";")),
        text(info.dnssec.as_deref()),
        text(info.registrant_email.as_deref()),
        text(info.registrant_phone.as_deref()),
        text(info.registrant_address.as_deref()),
        text(info.registrant_country.as_deref()),
        text(info.admin_name.as_deref()),
        text(info.admin_organization.as_deref()),
        text(info.admin_email.as_deref()),
        text(info.admin_phone.as_deref()),
        text(info.tech_name.as_deref()),
        text(info.tech_organization.as_deref()),
        text(info.tech_email.as_deref()),
        text(info.tech_phone.as_deref()),
        text(info.whois_server.as_deref()),
        text(info.rdap_url.as_deref()),
        text(info.registrar_abuse_email.as_deref()),
        text(info.registrar_abuse_phone.as_deref()),
        text(info.registrar_iana_id.as_deref()),
        text(info.registrar_url.as_deref()),
        plain(info.days_until_expiration),
        plain(info.domain_age_days),
        plain(info.expiry_status),
        text(info.availability_verdict.as_deref()),
    ])
}

fn ssl_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Ssl(r) = data else {
        return None;
    };
    let leaf = r.chain.first();
    Some(vec![
        text(leaf.map(|c| c.subject.as_str())),
        text(leaf.map(|c| c.issuer.as_str())),
        ymd(leaf.map(|c| c.valid_from)),
        ymd(leaf.map(|c| c.valid_until)),
        r.days_until_expiry.to_string(),
        text(leaf.and_then(|c| c.signature_algorithm.as_deref())),
        text(leaf.and_then(|c| c.key_type.as_deref())),
        plain(leaf.and_then(|c| c.key_bits)),
        r.chain.len().to_string(),
        r.san_names.len().to_string(),
        escape_csv_field(&join_sans(&r.san_names)),
        text(r.protocol_version.as_deref()),
        r.is_valid.to_string(),
    ])
}

fn posture_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Posture(p) = data else {
        return None;
    };
    let verdict = |v: seer_core::PostureVerdict| v.as_str().to_string();
    Some(vec![
        verdict(p.spf.verdict),
        text(p.spf.all_qualifier.as_deref()),
        verdict(p.dmarc.verdict),
        text(p.dmarc.policy.as_deref()),
        verdict(p.mta_sts.verdict),
        verdict(p.bimi.verdict),
        verdict(p.dane.verdict),
        escape_csv_field(&p.notes.join(";")),
    ])
}

fn confusables_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Confusables(r) = data else {
        return None;
    };
    let registered: Vec<String> = r
        .registered
        .iter()
        .map(|l| format!("{}({})", l.domain, l.technique))
        .collect();
    Some(vec![
        r.candidates_generated.to_string(),
        r.candidates_checked.to_string(),
        r.registered.len().to_string(),
        escape_csv_field(&registered.join(";")),
    ])
}

fn caa_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Caa(p) = data else {
        return None;
    };
    let tag_values = |tag: &str| {
        let values: Vec<&str> = p
            .records
            .iter()
            .filter(|r| r.tag == tag)
            .map(|r| r.value.as_str())
            .collect();
        escape_csv_field(&values.join(";"))
    };
    Some(vec![
        p.has_policy.to_string(),
        text(p.effective_domain.as_deref()),
        tag_values("issue"),
        tag_values("issuewild"),
        escape_csv_field(&p.iodef.join(";")),
        text(p.wildcard_note.as_deref()),
    ])
}

fn blocklist_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Blocklist(r) = data else {
        return None;
    };
    let listings: Vec<String> = r
        .listings
        .iter()
        .map(|l| format!("{}@{}", l.target, l.zone))
        .collect();
    Some(vec![
        r.listed.to_string(),
        r.targets.len().to_string(),
        r.lists_checked.to_string(),
        r.unavailable.len().to_string(),
        escape_csv_field(&listings.join(";")),
    ])
}

fn routing_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    use seer_core::RpkiStatus;
    let BulkResultData::Routing(r) = data else {
        return None;
    };
    let mut asns: Vec<u32> = r
        .addresses
        .iter()
        .filter_map(|a| a.origin.as_ref().map(|o| o.asn))
        .collect();
    asns.sort_unstable();
    asns.dedup();
    let asns: Vec<String> = asns.iter().map(|asn| format!("AS{asn}")).collect();
    let count = |status: RpkiStatus| {
        r.addresses
            .iter()
            .filter(|a| a.rpki == status)
            .count()
            .to_string()
    };
    let invalid: Vec<String> = r
        .addresses
        .iter()
        .filter(|a| a.rpki == RpkiStatus::Invalid)
        .map(|a| match &a.origin {
            Some(o) => format!("{}({} AS{})", a.address, o.prefix, o.asn),
            None => a.address.to_string(),
        })
        .collect();
    Some(vec![
        r.addresses.len().to_string(),
        asns.join(";"),
        count(RpkiStatus::Valid),
        count(RpkiStatus::Invalid),
        count(RpkiStatus::NotFound),
        count(RpkiStatus::Unknown),
        escape_csv_field(&invalid.join(";")),
    ])
}

fn audit_cells(_: &BulkOperation, data: &BulkResultData) -> Option<Vec<String>> {
    let BulkResultData::Audit(s) = data else {
        return None;
    };
    // Finding ids are seer's own fixed vocabulary.
    let ids: Vec<&str> = s.findings.iter().map(|f| f.id.as_str()).collect();
    Some(vec![
        plain(s.grade),
        plain(s.score),
        s.passed.to_string(),
        s.complete.to_string(),
        s.critical.to_string(),
        s.high.to_string(),
        s.medium.to_string(),
        s.low.to_string(),
        s.info.to_string(),
        ids.join(";"),
    ])
}

/// Escapes a CSV field for safe output, following RFC 4180 with Excel formula
/// injection protection.
///
/// # Anti-formula protection
/// Fields starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with a
/// single quote (`'`) to prevent formula injection in Excel and LibreOffice.
/// This prefix is a display convention specific to spreadsheet applications and
/// will appear as a literal character in non-spreadsheet CSV parsers.
///
/// For programmatic CSV consumption (non-spreadsheet), consider using the
/// `--format json` output instead which does not apply this transformation.
pub fn escape_csv_field(s: &str) -> String {
    // Protect against CSV injection by prefixing formula-starting characters with a single quote
    // This prevents Excel/Sheets from interpreting the content as a formula
    let s = if s.starts_with('=')
        || s.starts_with('+')
        || s.starts_with('-')
        || s.starts_with('@')
        || s.starts_with('\t')
        || s.starts_with('\r')
    {
        format!("'{}", s)
    } else {
        s.to_string()
    };

    // RFC 4180 quoting: if the field contains a comma, double-quote, or newline,
    // wrap it in double quotes and escape internal double-quotes by doubling them.
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// SAN limit before truncation in CSV output. A handful of certs have
/// hundreds of SANs (wildcards, CDNs); writing them all into a single CSV
/// cell makes the file unreadable. We keep the first `SAN_DISPLAY_LIMIT`
/// and append `;…+N more` so the column stays truthful about the count.
const SAN_DISPLAY_LIMIT: usize = 10;

/// Joins a SAN list with `;`, truncating to the first `SAN_DISPLAY_LIMIT`
/// entries and appending `;…+N more` when the list is longer.
pub fn join_sans(sans: &[String]) -> String {
    if sans.len() <= SAN_DISPLAY_LIMIT {
        return sans.join(";");
    }
    let head = sans[..SAN_DISPLAY_LIMIT].join(";");
    let remainder = sans.len() - SAN_DISPLAY_LIMIT;
    format!("{head};…+{remainder} more")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::utc_midnight;
    use seer_core::bulk::BulkOperation;
    use seer_core::ssl::{CertDetail, SslReport};

    #[test]
    fn join_sans_returns_all_when_under_limit() {
        let sans = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        assert_eq!(join_sans(&sans), "a.example.com;b.example.com");
    }

    #[test]
    fn join_sans_truncates_with_remainder_suffix() {
        // 12 SANs → first 10 joined, then ";…+2 more"
        let sans: Vec<String> = (1..=12).map(|i| format!("h{i}.example.com")).collect();
        let joined = join_sans(&sans);
        let expected_first_ten = (1..=10)
            .map(|i| format!("h{i}.example.com"))
            .collect::<Vec<_>>()
            .join(";");
        assert_eq!(joined, format!("{};…+2 more", expected_first_ten));
    }

    #[test]
    fn join_sans_exactly_ten_is_not_truncated() {
        let sans: Vec<String> = (1..=10).map(|i| format!("h{i}.example.com")).collect();
        let joined = join_sans(&sans);
        assert!(!joined.contains("more"), "got: {joined}");
        assert_eq!(joined.matches(';').count(), 9);
    }

    fn sample_cert_detail() -> CertDetail {
        CertDetail {
            subject: "CN=example.com".to_string(),
            issuer: "C=US, O=Test Org, CN=Test Root CA".to_string(),
            valid_from: utc_midnight(2024, 1, 30),
            valid_until: utc_midnight(2025, 3, 1),
            serial_number: "deadbeef".to_string(),
            signature_algorithm: Some("sha256WithRSAEncryption".to_string()),
            is_ca: false,
            key_type: Some("RSA".to_string()),
            key_bits: Some(2048),
        }
    }

    fn sample_report() -> SslReport {
        SslReport {
            domain: "example.com".to_string(),
            chain: vec![
                sample_cert_detail(),
                CertDetail {
                    is_ca: true,
                    ..sample_cert_detail()
                },
            ],
            protocol_version: Some("TLSv1.3".to_string()),
            san_names: vec!["example.com".to_string(), "www.example.com".to_string()],
            is_valid: true,
            hostname_verified: true,
            days_until_expiry: 89,
            caa: None,
            warnings: vec![],
            legacy_tls: seer_core::LegacyTls::default(),
            weak_cipher: seer_core::WeakCipher::default(),
            ocsp_stapled: false,
        }
    }

    #[test]
    fn ssl_csv_emits_expected_header_and_row() {
        let report = sample_report();
        let result = BulkResult {
            operation: BulkOperation::Ssl {
                domain: "example.com".to_string(),
            },
            success: true,
            data: Some(BulkResultData::Ssl(report)),
            error: None,
            duration_ms: 612,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "ssl");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().expect("header line"),
            "domain,success,subject,issuer,valid_from,valid_until,days_remaining,signature_algorithm,key_type,key_bits,chain_length,san_count,sans,protocol_version,is_valid,duration_ms,error"
        );
        let row = lines.next().expect("data row");
        // Spot-check key fields are present and ordered correctly.
        assert!(row.starts_with("example.com,true,CN=example.com,"));
        assert!(row.contains(",2024-01-30,2025-03-01,89,"));
        assert!(row.contains(",sha256WithRSAEncryption,RSA,2048,"));
        // chain_length=2, san_count=2, sans joined
        assert!(row.contains(",2,2,example.com;www.example.com,"));
        assert!(row.contains(",TLSv1.3,true,612,"));
        assert!(
            row.contains("\"C=US, O=Test Org, CN=Test Root CA\""),
            "issuer should be RFC-4180 quoted when it contains commas; got row: {row}"
        );
    }

    #[test]
    fn ssl_csv_failure_row_has_empty_ssl_columns() {
        let result = BulkResult {
            operation: BulkOperation::Ssl {
                domain: "broken.invalid".to_string(),
            },
            success: false,
            data: None,
            error: Some("could not resolve broken.invalid".to_string()),
            duration_ms: 12,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "ssl");
        let row = csv.lines().nth(1).expect("data row");
        // domain, success=false, then 13 empty SSL columns, then duration, then error.
        assert!(row.starts_with("broken.invalid,false,,,,,,,,,,,,,,12,"));
        assert!(row.ends_with("could not resolve broken.invalid"));
    }

    fn sample_posture() -> seer_core::EmailPosture {
        use seer_core::{
            BimiPolicy, DanePolicy, DmarcPolicy, EmailPosture, MailExchangers, MtaStsPolicy,
            PostureVerdict, SpfPolicy,
        };
        EmailPosture {
            domain: "example.com".to_string(),
            spf: SpfPolicy {
                present: true,
                record: Some("v=spf1 -all".to_string()),
                all_qualifier: Some("-".to_string()),
                verdict: PostureVerdict::Strict,
                permerror: None,
                dns_lookups: None,
                includes: Vec::new(),
            },
            dmarc: DmarcPolicy {
                present: true,
                record: Some("v=DMARC1; p=reject".to_string()),
                policy: Some("reject".to_string()),
                subdomain_policy: None,
                effective_policy: Some("reject".to_string()),
                aggregate_reports: vec![],
                percent: None,
                external_reports: vec![],
                verdict: PostureVerdict::Strict,
            },
            mta_sts: MtaStsPolicy {
                present: true,
                record: Some("v=STSv1; id=2024".to_string()),
                id: Some("2024".to_string()),
                verdict: PostureVerdict::Present,
            },
            tls_rpt: seer_core::TlsRptPolicy::default(),
            bimi: BimiPolicy {
                present: false,
                record: None,
                logo_url: None,
                authority_url: None,
                verdict: PostureVerdict::Absent,
            },
            dane: DanePolicy {
                present: false,
                records: vec![],
                verdict: PostureVerdict::Absent,
                smtp_lookup_failed: false,
            },
            mx: MailExchangers::Hosts(vec!["mx.example.com".to_string()]),
            mx_issues: vec![],
            notes: vec!["strong posture".to_string()],
        }
    }

    #[test]
    fn posture_csv_emits_expected_header_and_row() {
        let result = BulkResult {
            operation: BulkOperation::Posture {
                domain: "example.com".to_string(),
            },
            success: true,
            data: Some(BulkResultData::Posture(sample_posture())),
            error: None,
            duration_ms: 842,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "posture");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().expect("header line"),
            "domain,success,spf_verdict,spf_all_qualifier,dmarc_verdict,dmarc_policy,mta_sts_verdict,bimi_verdict,dane_verdict,notes,duration_ms,error"
        );
        let row = lines.next().expect("data row");
        // The `-` all-qualifier must be formula-guarded (leading `-` in a cell).
        assert!(
            row.starts_with("example.com,true,strict,'-,strict,reject,present,absent,absent,"),
            "got row: {row}"
        );
        assert!(row.contains("strong posture"));
        assert!(row.contains(",842,"));
    }

    #[test]
    fn confusables_csv_emits_expected_header_and_row() {
        let report = seer_core::ConfusableReport {
            domain: "example.com".to_string(),
            candidates_generated: 214,
            candidates_checked: 180,
            registered: vec![seer_core::RegisteredLookalike {
                domain: "examp1e.com".to_string(),
                technique: "homoglyph".to_string(),
                registrar: None,
                creation_date: None,
                nameservers: vec![],
            }],
            lookups_failed: 0,
        };
        let result = BulkResult {
            operation: BulkOperation::Confusables {
                domain: "example.com".to_string(),
            },
            success: true,
            data: Some(BulkResultData::Confusables(report)),
            error: None,
            duration_ms: 9214,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "confusables");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().expect("header line"),
            "domain,success,candidates_generated,candidates_checked,registered_count,registered,duration_ms,error"
        );
        let row = lines.next().expect("data row");
        assert!(
            row.starts_with("example.com,true,214,180,1,examp1e.com(homoglyph),9214,"),
            "got row: {row}"
        );
    }

    #[test]
    fn caa_csv_emits_expected_header_and_row() {
        let policy = seer_core::CaaPolicy {
            records: vec![
                seer_core::CaaRecord {
                    flags: 0,
                    tag: "issue".to_string(),
                    value: "letsencrypt.org".to_string(),
                },
                seer_core::CaaRecord {
                    flags: 0,
                    tag: "issue".to_string(),
                    value: "digicert.com".to_string(),
                },
                seer_core::CaaRecord {
                    flags: 0,
                    tag: "iodef".to_string(),
                    value: "mailto:security@example.com".to_string(),
                },
            ],
            effective_domain: Some("example.com".to_string()),
            has_policy: true,
            issuer_match: None,
            iodef: vec!["mailto:security@example.com".to_string()],
            wildcard_note: None,
            lookup_failed: false,
            note: "CAA restricts which CAs may issue".to_string(),
        };
        let result = BulkResult {
            operation: BulkOperation::Caa {
                domain: "example.com".to_string(),
            },
            success: true,
            data: Some(BulkResultData::Caa(policy)),
            error: None,
            duration_ms: 133,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "caa");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().expect("header line"),
            "domain,success,has_policy,effective_domain,issue,issuewild,iodef,wildcard_note,duration_ms,error"
        );
        let row = lines.next().expect("data row");
        assert!(
            row.starts_with(
                "example.com,true,true,example.com,letsencrypt.org;digicert.com,,mailto:security@example.com,,133,"
            ),
            "got row: {row}"
        );
    }

    /// Every `BULK_OPS` row, and each alias, exports data columns.
    #[test]
    fn every_bulk_op_has_csv_data_columns() {
        let names = crate::ops::BULK_OPS.iter().map(|op| op.name);
        for op in names.chain(["dns", "propagation"]) {
            assert!(
                crate::ops::bulk_operation_for(op, String::new(), seer_core::RecordType::A)
                    .is_some(),
                "{op} is not a bulk op"
            );
            let (columns, _, _) = csv_layout(op);
            assert!(column_count(columns) > 0, "{op} has no CSV layout");
        }
    }

    #[test]
    fn new_op_failure_rows_have_empty_data_columns() {
        for (op, operation) in [
            (
                "posture",
                BulkOperation::Posture {
                    domain: "bad.invalid".to_string(),
                },
            ),
            (
                "confusables",
                BulkOperation::Confusables {
                    domain: "bad.invalid".to_string(),
                },
            ),
            (
                "caa",
                BulkOperation::Caa {
                    domain: "bad.invalid".to_string(),
                },
            ),
        ] {
            let result = BulkResult {
                operation,
                success: false,
                data: None,
                error: Some("boom".to_string()),
                duration_ms: 7,
            };
            let csv = bulk_results_to_csv(std::slice::from_ref(&result), op);
            let header = csv.lines().next().expect("header");
            let row = csv.lines().nth(1).expect("data row");
            assert_eq!(
                header.matches(',').count(),
                row.matches(',').count(),
                "{op} failure row must match header column count; row: {row}"
            );
            assert!(row.starts_with("bad.invalid,false,"), "got: {row}");
            assert!(row.ends_with(",7,boom"), "got: {row}");
        }
    }

    #[test]
    fn prop_csv_uses_core_consensus_percentage_not_response_rate() {
        // All 10 servers answered, but only 7 agreed with the consensus.
        // The CSV previously recomputed responded/total (→ 100.0) instead of
        // core's consensus-based figure (→ 70.0) that human/markdown show.
        let prop = seer_core::dns::PropagationResult {
            domain: "example.com".to_string(),
            record_type: seer_core::RecordType::A,
            servers_checked: 10,
            servers_responding: 10,
            propagation_percentage: 70.0,
            results: vec![],
            consensus_values: vec![],
            inconsistencies: vec![],
            unreachable_servers: vec![],
            dnssec_validated: false,
            nameserver_details: None,
        };
        let result = BulkResult {
            operation: BulkOperation::Propagation {
                domain: "example.com".to_string(),
                record_type: seer_core::RecordType::A,
            },
            success: true,
            data: Some(BulkResultData::Propagation(prop)),
            error: None,
            duration_ms: 42,
        };
        let csv = bulk_results_to_csv(std::slice::from_ref(&result), "prop");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().expect("header"),
            "domain,success,propagation_pct,servers_total,servers_responded,duration_ms,error"
        );
        assert_eq!(
            lines.next().expect("data row"),
            "example.com,true,70.0,10,10,42,"
        );
    }

    #[test]
    fn info_csv_includes_registrar_detail_and_lifecycle_columns() {
        // The PR #101 registrar-detail + lifecycle fields must reach the bulk
        // "info" CSV export, matching what JSON/YAML already expose
        // (2026-07-11 review). Also guards header/row column parity for both
        // the populated and the failure row shapes.
        let whois = seer_core::WhoisResponse::parse(
            "example.com",
            "whois.test",
            "Registrar: Example Registrar\n\
             Creation Date: 2020-01-01T00:00:00Z\n\
             Registry Expiry Date: 2099-01-01T00:00:00Z\n\
             Domain Status: clientTransferProhibited\n",
        );
        let mut info =
            seer_core::domain_info::DomainInfo::from_sources("example.com", None, Some(&whois));
        info.registrar_abuse_email = Some("abuse@registrar.test".to_string());
        info.registrar_iana_id = Some("9999".to_string());

        let results = [
            BulkResult {
                operation: BulkOperation::Info {
                    domain: "example.com".to_string(),
                },
                success: true,
                data: Some(BulkResultData::Info(info)),
                error: None,
                duration_ms: 5,
            },
            BulkResult {
                operation: BulkOperation::Info {
                    domain: "bad.invalid".to_string(),
                },
                success: false,
                data: None,
                error: Some("boom".to_string()),
                duration_ms: 7,
            },
        ];
        let csv = bulk_results_to_csv(&results, "info");
        let mut lines = csv.lines();
        let header = lines.next().expect("header");
        for col in [
            "registrar_abuse_email",
            "registrar_abuse_phone",
            "registrar_iana_id",
            "registrar_url",
            "days_until_expiration",
            "domain_age_days",
            "expiry_status",
        ] {
            assert!(header.contains(col), "missing column {col} in: {header}");
        }
        let populated = lines.next().expect("populated row");
        assert!(populated.contains("abuse@registrar.test"), "{populated}");
        assert!(populated.contains("9999"), "{populated}");
        let failure = lines.next().expect("failure row");
        for row in [populated, failure] {
            assert_eq!(
                header.matches(',').count(),
                row.matches(',').count(),
                "info row must match header column count; row: {row}"
            );
        }
    }

    /// Byte-exact CSV goldens for every bulk operation (populated + failure rows),
    /// so any change to `bulk_results_to_csv` that moves a column, drops an
    /// escape, or adds one to a numeric cell fails loudly.
    mod csv_golden {
        use crate::bulk_csv::bulk_results_to_csv;
        use seer_core::bulk::{BulkOperation, BulkResult, BulkResultData};
        use seer_core::dns::{RecordData, RecordType};

        fn date(y: i16, m: i8, d: i8) -> jiff::Timestamp {
            crate::utils::utc_midnight(y, m, d)
        }

        fn ok(operation: BulkOperation, data: BulkResultData) -> BulkResult {
            BulkResult {
                operation,
                success: true,
                data: Some(data),
                error: None,
                duration_ms: 42,
            }
        }

        fn failed(operation: BulkOperation) -> BulkResult {
            BulkResult {
                operation,
                success: false,
                data: None,
                error: Some("timed out, giving up".to_string()),
                duration_ms: 7,
            }
        }

        fn whois() -> seer_core::WhoisResponse {
            seer_core::WhoisResponse::parse(
                "example.com",
                "whois.test",
                "Registrar: Example Registrar, LLC\n\
             Creation Date: 1995-08-14T04:00:00Z\n\
             Registry Expiry Date: 2025-08-13T04:00:00Z\n\
             Updated Date: 2024-08-14T07:01:34Z\n",
            )
        }

        fn rdap() -> seer_core::RdapResponse {
            serde_json::from_value(serde_json::json!({
                "ldhName": "example.com",
                "events": [
                    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2025-08-13T04:00:00Z"},
                    {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:34Z"}
                ],
                "entities": [{
                    "objectClassName": "entity",
                    "handle": "376",
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "=Formula Registrar"]]]
                }]
            }))
            .unwrap()
        }

        fn avail() -> seer_core::AvailabilityResult {
            seer_core::AvailabilityResult {
                domain: "free.example".to_string(),
                available: true,
                confidence: "high".to_string(),
                method: "rdap".to_string(),
                details: Some("No RDAP object, domain unregistered".to_string()),
                block: None,
            }
        }

        fn csv(op: &str, results: &[BulkResult]) -> String {
            bulk_results_to_csv(results, op)
        }

        #[test]
        fn status_golden() {
            let status = seer_core::StatusResponse {
                domain: "example.com".to_string(),
                http_status: Some(200),
                http_status_text: Some("OK".to_string()),
                title: Some("Example, Inc.".to_string()),
                final_url: None,
                plain_http: None,
                certificate: Some(seer_core::status::CertificateInfo {
                    issuer: "DigiCert Inc".to_string(),
                    subject: "example.com".to_string(),
                    valid_from: date(2024, 1, 30),
                    valid_until: date(2025, 3, 1),
                    // Negative: numeric cells are never formula-guarded.
                    days_until_expiry: -3,
                    is_valid: false,
                    hostname_verified: true,
                }),
                domain_expiration: Some(seer_core::status::DomainExpiration {
                    expiration_date: date(2025, 8, 13),
                    days_until_expiry: 204,
                    registrar: Some("RESERVED-IANA".to_string()),
                }),
                dns_resolution: Some(seer_core::status::DnsResolution {
                    a_records: vec!["93.184.216.34".to_string()],
                    aaaa_records: vec!["2606:2800::1".to_string(), "2606:2800::2".to_string()],
                    cname_target: None,
                    nameservers: vec!["a.iana-servers.net".to_string()],
                    resolves: true,
                }),
                caa: None,
                errors: vec![],
            };
            let results = [
                ok(
                    BulkOperation::Status {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Status(status),
                ),
                failed(BulkOperation::Status {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("status", &results),
                concat!(
                    "domain,success,http_status,http_status_text,title,ssl_issuer,ssl_valid_until,ssl_days_remaining,domain_expires,domain_days_remaining,registrar,dns_resolves,dns_a_records,dns_aaaa_records,dns_cname,dns_nameservers,duration_ms,error\n",
                    "example.com,true,200,OK,\"Example, Inc.\",DigiCert Inc,2025-03-01,-3,2025-08-13,204,RESERVED-IANA,true,93.184.216.34,2606:2800::1;2606:2800::2,,a.iana-servers.net,42,\n",
                    "bad.invalid,false,,,,,,,,,,,,,,,7,\"timed out, giving up\"\n",
                )
            );
        }

        fn lookup_results() -> Vec<BulkResult> {
            let op = |d: &str| BulkOperation::Lookup { domain: d.into() };
            vec![
                ok(
                    op("rdap.example"),
                    BulkResultData::Lookup(seer_core::LookupResult::Rdap {
                        data: Box::new(rdap()),
                        whois_fallback: None,
                    }),
                ),
                ok(
                    op("whois.example"),
                    BulkResultData::Lookup(seer_core::LookupResult::Whois {
                        data: whois(),
                        rdap_error: None,
                        rdap_fallback: None,
                        dns_nameservers: None,
                    }),
                ),
                ok(
                    op("free.example"),
                    BulkResultData::Lookup(seer_core::LookupResult::Available {
                        data: Box::new(avail()),
                        rdap_error: "404".to_string(),
                        whois_error: "no match".to_string(),
                        whois_data: None,
                    }),
                ),
                failed(op("bad.invalid")),
            ]
        }

        #[test]
        fn lookup_golden() {
            assert_eq!(
                csv("lookup", &lookup_results()),
                concat!(
                    "domain,success,registrar,created,expires,updated,duration_ms,availability_verdict,error\n",
                    "rdap.example,true,'=Formula Registrar,1995-08-14,2025-08-13,2024-08-14,42,,\n",
                    "whois.example,true,\"Example Registrar, LLC\",1995-08-14,2025-08-13,2024-08-14,42,,\n",
                    "free.example,true,,,,,42,available,\n",
                    "bad.invalid,false,,,,,7,,\"timed out, giving up\"\n",
                )
            );
        }

        #[test]
        fn whois_and_rdap_golden() {
            let whois_results = [
                ok(
                    BulkOperation::Whois {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Whois(whois()),
                ),
                failed(BulkOperation::Whois {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("whois", &whois_results),
                concat!(
                    "domain,success,registrar,created,expires,updated,duration_ms,availability_verdict,error\n",
                    "example.com,true,\"Example Registrar, LLC\",1995-08-14,2025-08-13,2024-08-14,42,,\n",
                    "bad.invalid,false,,,,,7,,\"timed out, giving up\"\n",
                )
            );
            let rdap_results = [
                ok(
                    BulkOperation::Rdap {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Rdap(Box::new(rdap())),
                ),
                failed(BulkOperation::Rdap {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("rdap", &rdap_results),
                concat!(
                    "domain,success,registrar,created,expires,updated,duration_ms,availability_verdict,error\n",
                    "example.com,true,'=Formula Registrar,1995-08-14,2025-08-13,2024-08-14,42,,\n",
                    "bad.invalid,false,,,,,7,,\"timed out, giving up\"\n",
                )
            );
        }

        #[test]
        fn dig_golden_including_alias() {
            let op = |d: &str| BulkOperation::Dns {
                domain: d.to_string(),
                record_type: RecordType::MX,
            };
            let record = |preference, exchange: &str| seer_core::DnsRecord {
                name: "example.com".to_string(),
                record_type: RecordType::MX,
                ttl: 300,
                data: RecordData::MX {
                    preference,
                    exchange: exchange.to_string(),
                },
            };
            let results = [
                ok(
                    op("example.com"),
                    BulkResultData::Dns(vec![
                        record(10, "mail.example.com."),
                        record(20, "backup.example.com."),
                    ]),
                ),
                ok(op("empty.example"), BulkResultData::Dns(vec![])),
                failed(op("bad.invalid")),
            ];
            let expected = concat!(
                "domain,success,record_type,records,duration_ms,error\n",
                "example.com,true,MX,10 mail.example.com.; 20 backup.example.com.,42,\n",
                "empty.example,true,MX,,42,\n",
                "bad.invalid,false,,,7,\"timed out, giving up\"\n"
            );
            assert_eq!(csv("dig", &results), expected);
            assert_eq!(csv("dns", &results), expected);
        }

        #[test]
        fn avail_golden() {
            let results = [
                ok(
                    BulkOperation::Avail {
                        domain: "free.example".into(),
                    },
                    BulkResultData::Avail(avail()),
                ),
                failed(BulkOperation::Avail {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("avail", &results),
                concat!(
                    "domain,success,available,confidence,method,details,duration_ms,error\n",
                    "free.example,true,true,high,rdap,\"No RDAP object, domain unregistered\",42,\n",
                    "bad.invalid,false,,,,,7,\"timed out, giving up\"\n",
                )
            );
        }

        #[test]
        fn prop_golden_including_alias() {
            let op = |d: &str| BulkOperation::Propagation {
                domain: d.to_string(),
                record_type: RecordType::A,
            };
            let prop = seer_core::dns::PropagationResult {
                domain: "example.com".to_string(),
                record_type: RecordType::A,
                servers_checked: 30,
                servers_responding: 29,
                propagation_percentage: 96.666,
                results: vec![],
                consensus_values: vec![],
                inconsistencies: vec![],
                unreachable_servers: vec![],
                dnssec_validated: false,
                nameserver_details: None,
            };
            let results = [
                ok(op("example.com"), BulkResultData::Propagation(prop)),
                failed(op("bad.invalid")),
            ];
            let expected = concat!(
                "domain,success,propagation_pct,servers_total,servers_responded,duration_ms,error\n",
                "example.com,true,96.7,30,29,42,\n",
                "bad.invalid,false,,,,7,\"timed out, giving up\"\n",
            );
            assert_eq!(csv("prop", &results), expected);
            assert_eq!(csv("propagation", &results), expected);
        }

        #[test]
        fn info_golden() {
            let mut info = seer_core::domain_info::DomainInfo::from_sources(
                "example.com",
                Some(&rdap()),
                Some(&whois()),
            );
            info.availability_verdict = Some("registered".to_string());
            info.registrant_phone = Some("+1.5555550100".to_string());
            // Pin the clock-derived lifecycle fields so the golden is stable.
            info.days_until_expiration = Some(-405);
            info.domain_age_days = Some(11362);
            info.expiry_status = Some(seer_core::domain_info::ExpiryStatus::Expired);
            let results = [
                ok(
                    BulkOperation::Info {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Info(info),
                ),
                failed(BulkOperation::Info {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("info", &results),
                concat!(
                    "domain,success,source,registrar,registrant,organization,created,expires,updated,nameservers,status,dnssec,registrant_email,registrant_phone,registrant_address,registrant_country,admin_name,admin_organization,admin_email,admin_phone,tech_name,tech_organization,tech_email,tech_phone,whois_server,rdap_url,registrar_abuse_email,registrar_abuse_phone,registrar_iana_id,registrar_url,days_until_expiration,domain_age_days,expiry_status,availability_verdict,duration_ms,error\n",
                    "example.com,true,both,'=Formula Registrar,,,1995-08-14,2025-08-13,2024-08-14,,,,,'+1.5555550100,,,,,,,,,,,whois.test,,,,,,-405,11362,expired,registered,42,\n",
                    "bad.invalid,false,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,7,\"timed out, giving up\"\n",
                )
            );
        }

        #[test]
        fn ssl_posture_confusables_caa_golden() {
            let ssl = [
                ok(
                    BulkOperation::Ssl {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Ssl(super::sample_report()),
                ),
                failed(BulkOperation::Ssl {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("ssl", &ssl),
                concat!(
                    "domain,success,subject,issuer,valid_from,valid_until,days_remaining,signature_algorithm,key_type,key_bits,chain_length,san_count,sans,protocol_version,is_valid,duration_ms,error\n",
                    "example.com,true,CN=example.com,\"C=US, O=Test Org, CN=Test Root CA\",2024-01-30,2025-03-01,89,sha256WithRSAEncryption,RSA,2048,2,2,example.com;www.example.com,TLSv1.3,true,42,\n",
                    "bad.invalid,false,,,,,,,,,,,,,,7,\"timed out, giving up\"\n",
                )
            );
            let posture = [
                ok(
                    BulkOperation::Posture {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Posture(super::sample_posture()),
                ),
                failed(BulkOperation::Posture {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("posture", &posture),
                concat!(
                    "domain,success,spf_verdict,spf_all_qualifier,dmarc_verdict,dmarc_policy,mta_sts_verdict,bimi_verdict,dane_verdict,notes,duration_ms,error\n",
                    "example.com,true,strict,'-,strict,reject,present,absent,absent,strong posture,42,\n",
                    "bad.invalid,false,,,,,,,,,7,\"timed out, giving up\"\n",
                )
            );
            let report = seer_core::ConfusableReport {
                domain: "example.com".to_string(),
                candidates_generated: 214,
                candidates_checked: 180,
                registered: vec![
                    seer_core::RegisteredLookalike {
                        domain: "examp1e.com".to_string(),
                        technique: "homoglyph".to_string(),
                        registrar: None,
                        creation_date: None,
                        nameservers: vec![],
                    },
                    seer_core::RegisteredLookalike {
                        domain: "exampel.com".to_string(),
                        technique: "transposition".to_string(),
                        registrar: None,
                        creation_date: None,
                        nameservers: vec![],
                    },
                ],
                lookups_failed: 0,
            };
            let confusables = [
                ok(
                    BulkOperation::Confusables {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Confusables(report),
                ),
                failed(BulkOperation::Confusables {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("confusables", &confusables),
                concat!(
                    "domain,success,candidates_generated,candidates_checked,registered_count,registered,duration_ms,error\n",
                    "example.com,true,214,180,2,examp1e.com(homoglyph);exampel.com(transposition),42,\n",
                    "bad.invalid,false,,,,,7,\"timed out, giving up\"\n",
                )
            );
            let caa_record = |tag: &str, value: &str| seer_core::CaaRecord {
                flags: 0,
                tag: tag.to_string(),
                value: value.to_string(),
            };
            let policy = seer_core::CaaPolicy {
                records: vec![
                    caa_record("issue", "letsencrypt.org"),
                    caa_record("issuewild", "digicert.com"),
                    caa_record("iodef", "mailto:security@example.com"),
                ],
                effective_domain: Some("example.com".to_string()),
                has_policy: true,
                issuer_match: None,
                iodef: vec!["mailto:security@example.com".to_string()],
                wildcard_note: Some("wildcards restricted, see issuewild".to_string()),
                lookup_failed: false,
                note: "CAA restricts which CAs may issue".to_string(),
            };
            let caa = [
                ok(
                    BulkOperation::Caa {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Caa(policy),
                ),
                failed(BulkOperation::Caa {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("caa", &caa),
                concat!(
                    "domain,success,has_policy,effective_domain,issue,issuewild,iodef,wildcard_note,duration_ms,error\n",
                    "example.com,true,true,example.com,letsencrypt.org,digicert.com,mailto:security@example.com,\"wildcards restricted, see issuewild\",42,\n",
                    "bad.invalid,false,,,,,,,7,\"timed out, giving up\"\n",
                )
            );
        }

        #[test]
        fn blocklist_routing_and_audit_golden() {
            use seer_core::audit::Severity;
            use seer_core::{
                AddressRole, AuditSummary, BlocklistListing, BlocklistReport, RouteOrigin,
                RoutedAddress, RoutingReport, RpkiStatus, SummaryFinding,
            };
            let blocklist = BlocklistReport {
                domain: "example.com".into(),
                targets: vec![],
                listings: vec![BlocklistListing {
                    target: "192.0.2.25".into(),
                    list: "Spamhaus ZEN".into(),
                    zone: "zen.spamhaus.org".into(),
                    codes: vec!["127.0.0.2".into()],
                }],
                lists_checked: 5,
                unavailable: vec![],
                listed: true,
                unchecked: vec![],
                notes: vec![],
            };
            let rows = [
                ok(
                    BulkOperation::Blocklist {
                        domain: "example.com".into(),
                    },
                    BulkResultData::Blocklist(blocklist),
                ),
                failed(BulkOperation::Blocklist {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("blocklist", &rows),
                concat!(
                    "domain,success,listed,targets,lists_checked,lists_unavailable,listings,duration_ms,error\n",
                    "example.com,true,true,0,5,0,192.0.2.25@zen.spamhaus.org,42,\n",
                    "bad.invalid,false,,,,,,7,\"timed out, giving up\"\n",
                )
            );

            let address = |ip: &str, asn: u32, rpki: RpkiStatus| RoutedAddress {
                address: ip.parse().expect("ip"),
                roles: vec![AddressRole::Web],
                hosts: vec!["example.com".into()],
                origin: Some(RouteOrigin {
                    asn,
                    prefix: "192.0.2.0/24".into(),
                    name: None,
                    country: None,
                }),
                rpki,
            };
            let routing = RoutingReport {
                domain: "example.com".into(),
                addresses: vec![
                    address("192.0.2.1", 64500, RpkiStatus::Valid),
                    address("192.0.2.2", 64496, RpkiStatus::Invalid),
                ],
                notes: vec![],
            };
            let rows = [ok(
                BulkOperation::Routing {
                    domain: "example.com".into(),
                },
                BulkResultData::Routing(routing),
            )];
            assert_eq!(
                csv("routing", &rows),
                concat!(
                    "domain,success,addresses,asns,rpki_valid,rpki_invalid,rpki_not_found,rpki_unknown,invalid_routes,duration_ms,error\n",
                    "example.com,true,2,AS64496;AS64500,1,1,0,0,192.0.2.2(192.0.2.0/24 AS64496),42,\n",
                )
            );

            let summary = AuditSummary {
                domain: "example.com".into(),
                grade: Some(seer_core::grade::Letter::B),
                score: Some(84),
                passed: true,
                complete: false,
                critical: 0,
                high: 1,
                medium: 0,
                low: 1,
                info: 0,
                findings: vec![
                    SummaryFinding {
                        id: "email.dmarc.missing".into(),
                        severity: Severity::High,
                        title: "No DMARC record".into(),
                        host: "example.com".into(),
                    },
                    SummaryFinding {
                        id: "tls.cert.no-sct".into(),
                        severity: Severity::Low,
                        title: "No SCTs".into(),
                        host: "example.com".into(),
                    },
                ],
            };
            let rows = [ok(
                BulkOperation::Audit {
                    domain: "example.com".into(),
                },
                BulkResultData::Audit(summary),
            )];
            assert_eq!(
                csv("audit", &rows),
                concat!(
                    "domain,success,grade,score,passed,complete,critical,high,medium,low,info,findings,duration_ms,error\n",
                    "example.com,true,B,84,true,false,0,1,0,1,0,email.dmarc.missing;tls.cert.no-sct,42,\n",
                )
            );
        }

        #[test]
        fn unknown_op_golden() {
            let results = [
                ok(
                    BulkOperation::Avail {
                        domain: "free.example".into(),
                    },
                    BulkResultData::Avail(avail()),
                ),
                failed(BulkOperation::Avail {
                    domain: "bad.invalid".into(),
                }),
            ];
            assert_eq!(
                csv("bogus", &results),
                concat!(
                    "domain,success,duration_ms,error\n",
                    "free.example,true,42,\n",
                    "bad.invalid,false,7,\"timed out, giving up\"\n"
                )
            );
        }
    }
}
