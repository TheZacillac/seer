//! Markdown renderers for the intelligence and operations reports: abuse
//! contacts, parking, provider stack, TLD sweep, portfolio, evidence
//! bundles, zone-file checks, mail reports and HTTPS service bindings.

use jiff::Timestamp;

use super::{heading, table_header, Bullets, MarkdownFormatter, MdCode, MdCodeCell, MdSafe};
use crate::abuse::AbuseReport;
use crate::doctor::DoctorReport;
use crate::evidence::EvidenceBundle;
use crate::mailreport::{MailReport, MailReportSummary};
use crate::parked::ParkedReport;
use crate::portfolio::PortfolioReport;
use crate::stack::StackReport;
use crate::svcb::ServiceReport;
use crate::sweep::SweepReport;
use crate::zone::ZoneCheckReport;

fn day(at: Option<Timestamp>) -> String {
    at.map_or_else(|| "—".to_string(), |d| d.strftime("%Y-%m-%d").to_string())
}

/// Remote text for a table cell, or `—` when absent.
fn cell(value: Option<&str>) -> String {
    value.map_or_else(|| "—".to_string(), |v| MdSafe(v).to_string())
}

/// A `### title` section of one text bullet per item; nothing when empty.
fn section(out: &mut Vec<String>, title: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    out.extend([String::new(), format!("### {title}"), String::new()]);
    out.extend(items.iter().map(|item| format!("- {}", MdSafe(item))));
}

/// `1 report` / `3 reports`.
fn reports(count: usize) -> String {
    match count {
        1 => "1 report".to_string(),
        n => format!("{n} reports"),
    }
}

impl MarkdownFormatter {
    /// `seer doctor`: a table of checks, then the overall verdict.
    pub(super) fn format_doctor(&self, report: &DoctorReport) -> String {
        let mut out = heading("## Doctor report".to_string());
        table_header(&mut out, &["Check", "Status", "Latency", "Detail"]);
        for check in &report.checks {
            let latency = check
                .latency_ms
                .map_or_else(|| "—".to_string(), |ms| format!("{ms}ms"));
            out.push(format!(
                "| {} | {} | {latency} | {} |",
                MdSafe(&check.name),
                check.status,
                MdSafe(&check.detail)
            ));
        }
        out.extend([String::new(), format!("**Overall:** {}", report.overall)]);
        out.join("\n")
    }

    pub(super) fn format_abuse(&self, report: &AbuseReport) -> String {
        let mut out = heading(format!("## Abuse contacts: {}", MdSafe(&report.domain)));
        if report.contacts.is_empty() {
            out.push("_No abuse contact found._".to_string());
        } else {
            table_header(&mut out, &["Role", "Name", "Email", "Phone", "Found via"]);
            for c in &report.contacts {
                let roles: Vec<&str> = c.roles.iter().map(|r| r.as_str()).collect();
                out.push(format!(
                    "| {} | {} | {} | {} | {} |",
                    roles.join(", "),
                    cell(c.name.as_deref()),
                    c.email
                        .as_deref()
                        .map_or_else(|| "—".to_string(), |e| format!("`{}`", MdCodeCell(e))),
                    cell(c.phone.as_deref()),
                    cell(c.found_via.as_deref()),
                ));
            }
        }
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }

    pub(super) fn format_parked(&self, report: &ParkedReport) -> String {
        let mut out = heading(format!("## Site use: {}", MdSafe(&report.domain)));
        let mut b = Bullets(&mut out);
        b.raw("Verdict", format_args!("**{}**", report.site_use.as_str()));
        b.code_opt("Final URL", &report.final_url);
        if let Some(status) = report.status {
            b.raw("HTTP status", status);
        }
        b.opt("Title", &report.title);
        b.code_list("Nameservers", &report.nameservers);
        section(&mut out, "Evidence", &report.evidence);
        out.join("\n")
    }

    pub(super) fn format_stack(&self, report: &StackReport) -> String {
        let mut out = heading(format!("## Providers: {}", MdSafe(&report.domain)));
        if !report.layers.is_empty() {
            table_header(&mut out, &["Layer", "Provider", "Hosts", "Network"]);
            for layer in &report.layers {
                let providers = if layer.providers.is_empty() {
                    "not recognized".to_string()
                } else {
                    layer.providers.join(", ")
                };
                out.push(format!(
                    "| {} | {providers} | {} | {} |",
                    layer.layer.as_str(),
                    MdSafe(&layer.hosts.join(", ")),
                    cell(layer.network.as_deref()),
                ));
            }
        }
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }

    pub(super) fn format_sweep(&self, report: &SweepReport) -> String {
        let mut out = heading(format!("## TLD sweep: {}", MdSafe(&report.label)));
        out.push(format!(
            "{} registered, {} available, {} unknown.",
            report.registered, report.available, report.unknown
        ));
        out.push(String::new());
        table_header(
            &mut out,
            &[
                "Domain",
                "State",
                "Registrar",
                "Organization",
                "Expires",
                "Detail",
            ],
        );
        for e in &report.entries {
            out.push(format!(
                "| `{}` | {} | {} | {} | {} | {} |",
                MdCodeCell(&e.domain),
                e.state.as_str(),
                cell(e.registrar.as_deref()),
                cell(e.organization.as_deref()),
                day(e.expires),
                cell(e.detail.as_deref()),
            ));
        }
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }

    pub(super) fn format_portfolio(&self, report: &PortfolioReport) -> String {
        let s = &report.summary;
        let mut out = heading(format!("## Portfolio: {} domains", s.total));
        let mut b = Bullets(&mut out);
        b.raw(
            "Registered",
            format_args!(
                "{} ({} unregistered, {} failed)",
                s.registered, s.unregistered, s.failed
            ),
        );
        b.raw(
            "Expiry",
            format_args!(
                "{} expired, {} within 30 days, {} within 60, {} within 90",
                s.expired, s.expiring_30, s.expiring_60, s.expiring_90
            ),
        );
        b.raw(
            "Transfer lock",
            format_args!("{} locked, {} unlocked", s.locked, s.unlocked),
        );
        b.raw(
            "DNSSEC",
            format_args!("{} signed, {} unsigned", s.signed, s.unsigned),
        );
        for (title, tallies) in [
            ("Registrars", &s.registrars),
            ("DNS providers", &s.dns_providers),
        ] {
            if tallies.is_empty() {
                continue;
            }
            out.extend([String::new(), format!("### {title}"), String::new()]);
            table_header(&mut out, &["Name", "Domains"]);
            for t in tallies {
                out.push(format!("| {} | {} |", MdSafe(&t.name), t.count));
            }
        }
        out.extend([String::new(), "### Domains".to_string(), String::new()]);
        table_header(
            &mut out,
            &[
                "Domain",
                "Expires",
                "Days left",
                "Registrar",
                "Locked",
                "DNSSEC",
                "Note",
            ],
        );
        let flag = |v: Option<bool>| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "—",
        };
        for d in &report.domains {
            let note = match (&d.error, d.registered) {
                (Some(error), _) => MdSafe(error).to_string(),
                (None, false) => "not registered".to_string(),
                (None, true) => String::new(),
            };
            out.push(format!(
                "| `{}` | {} | {} | {} | {} | {} | {note} |",
                MdCodeCell(&d.domain),
                day(d.expires),
                d.days_left
                    .map_or_else(|| "—".to_string(), |n| n.to_string()),
                cell(d.registrar.as_deref()),
                flag(d.locked),
                flag(d.dnssec),
            ));
        }
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }

    pub(super) fn format_evidence(&self, bundle: &EvidenceBundle) -> String {
        let mut out = heading(format!("## Evidence: {}", MdSafe(&bundle.domain)));
        let mut b = Bullets(&mut out);
        b.code("Captured", &bundle.captured_at.to_string());
        b.raw(
            "SHA-256",
            format_args!(
                "`{}` ({})",
                MdCode(&bundle.sha256),
                if bundle.verify() {
                    "matches the content"
                } else {
                    "does not match the content"
                }
            ),
        );
        match &bundle.registration {
            Some(result) => b.text(
                "Registration",
                &format!(
                    "{} (via {})",
                    result.registrar().unwrap_or_else(|| "unknown".into()),
                    result.protocol().unwrap_or("availability check")
                ),
            ),
            None => b.raw("Registration", "not captured"),
        }
        b.raw("DNS", format_args!("{} records", bundle.dns.len()));
        b.raw(
            "Certificate",
            if bundle.certificate.is_some() {
                "captured"
            } else {
                "not captured"
            },
        );
        match &bundle.http {
            Some(http) => {
                b.raw(
                    "HTTP",
                    format_args!("{} from `{}`", http.status, MdCode(&http.final_url)),
                );
                b.opt("Title", &http.title);
                b.raw(
                    "Body",
                    format_args!(
                        "{} bytes, sha256 `{}`",
                        http.body_bytes,
                        MdCode(&http.body_sha256)
                    ),
                );
            }
            None => b.raw("HTTP", "not captured"),
        }
        section(&mut out, "Not captured", &bundle.errors);
        out.join("\n")
    }

    pub(super) fn format_zone_check(&self, report: &ZoneCheckReport) -> String {
        let mut out = heading(format!("## Zone check: {}", MdSafe(&report.origin)));
        out.push(format!(
            "{} of {} RRsets match {}.",
            report.matching,
            report.rrsets,
            match &report.nameserver {
                Some(ns) => format!("`{}`", MdCode(ns)),
                None => "the default resolver".to_string(),
            }
        ));
        if !report.differences.is_empty() {
            out.push(String::new());
            table_header(&mut out, &["Name", "Type", "Result", "File", "Live"]);
            for d in &report.differences {
                let live = match &d.detail {
                    Some(detail) => MdSafe(detail).to_string(),
                    None => MdSafe(&d.live.join("; ")).to_string(),
                };
                out.push(format!(
                    "| `{}` | {} | {} | {} | {live} |",
                    MdCodeCell(&d.name),
                    d.record_type,
                    d.kind.as_str(),
                    MdSafe(&d.expected.join("; ")),
                ));
            }
        }
        section(&mut out, "Zone file problems", &report.lint);
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }

    pub(super) fn format_mail_reports(&self, summary: &MailReportSummary) -> String {
        let mut out = heading(format!("## Mail reports: {} files", summary.files.len()));
        let mut b = Bullets(&mut out);
        if summary.dmarc_reports > 0 {
            b.raw(
                "DMARC",
                format_args!(
                    "{} messages in {}, {} failing",
                    summary.dmarc_messages,
                    reports(summary.dmarc_reports),
                    summary.dmarc_failing
                ),
            );
        }
        if summary.tls_reports > 0 {
            b.raw(
                "TLS",
                format_args!(
                    "{} sessions in {}, {} failed",
                    summary.tls_successful + summary.tls_failed,
                    reports(summary.tls_reports),
                    summary.tls_failed
                ),
            );
        }
        if !summary.failing_sources.is_empty() {
            out.extend([
                String::new(),
                "### Sources failing DMARC".to_string(),
                String::new(),
            ]);
            table_header(&mut out, &["Source", "Messages", "From", "Seen by"]);
            for s in &summary.failing_sources {
                out.push(format!(
                    "| `{}` | {} | {} | {} |",
                    MdCodeCell(&s.source_ip),
                    s.count,
                    MdSafe(&s.header_from.join(", ")),
                    MdSafe(&s.reporters.join(", ")),
                ));
            }
        }
        if !summary.tls_failure_types.is_empty() {
            out.extend([String::new(), "### TLS failures".to_string(), String::new()]);
            table_header(&mut out, &["Result type", "Sessions"]);
            for (kind, count) in &summary.tls_failure_types {
                out.push(format!("| {} | {count} |", MdSafe(kind)));
            }
        }
        out.extend([String::new(), "### Files".to_string(), String::new()]);
        table_header(&mut out, &["File", "Kind", "Reporter", "Result"]);
        for f in &summary.files {
            let (kind, reporter, result) = match (&f.report, &f.error) {
                (Some(MailReport::Dmarc(r)), _) => (
                    "DMARC",
                    MdSafe(&r.org).to_string(),
                    format!("{} messages, {} failing", r.messages, r.failing),
                ),
                (Some(MailReport::TlsRpt(r)), _) => (
                    "TLS",
                    MdSafe(&r.org).to_string(),
                    format!("{} sessions, {} failed", r.successful + r.failed, r.failed),
                ),
                (None, error) => (
                    "—",
                    "—".to_string(),
                    MdSafe(error.as_deref().unwrap_or("not read")).to_string(),
                ),
            };
            out.push(format!(
                "| `{}` | {kind} | {reporter} | {result} |",
                MdCodeCell(&f.file)
            ));
        }
        out.join("\n")
    }

    pub(super) fn format_service(&self, report: &ServiceReport) -> String {
        let mut out = heading(format!("## HTTPS service: {}", MdSafe(&report.domain)));
        let mut b = Bullets(&mut out);
        b.raw(
            "HTTP/3",
            match (report.http3_in_dns, report.http3_in_alt_svc) {
                (true, true) => "advertised in DNS and Alt-Svc",
                (true, false) => "advertised in DNS",
                (false, true) => "advertised in Alt-Svc only",
                (false, false) => "not advertised",
            },
        );
        b.raw(
            "ECH",
            if report.ech {
                "configuration published"
            } else {
                "not published"
            },
        );
        b.code_opt("Alt-Svc", &report.alt_svc);
        if !report.bindings.is_empty() {
            out.push(String::new());
            table_header(
                &mut out,
                &["Priority", "Target", "ALPN", "Port", "ECH", "Hints"],
            );
            for binding in &report.bindings {
                let hints: Vec<&str> = binding
                    .ipv4_hints
                    .iter()
                    .chain(&binding.ipv6_hints)
                    .map(String::as_str)
                    .collect();
                out.push(format!(
                    "| {} | `{}` | {} | {} | {} | {} |",
                    binding.priority,
                    MdCodeCell(&binding.target),
                    MdSafe(&binding.alpn.join(", ")),
                    binding
                        .port
                        .map_or_else(|| "—".to_string(), |p| p.to_string()),
                    if binding.ech { "yes" } else { "no" },
                    MdSafe(&hints.join(", ")),
                ));
            }
        }
        section(&mut out, "Notes", &report.notes);
        out.join("\n")
    }
}
