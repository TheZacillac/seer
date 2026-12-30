//! Human (colored) renderers for the intelligence and operations reports:
//! abuse contacts, parking, provider stack, TLD sweep, portfolio, evidence
//! bundles, zone-file checks, mail reports and HTTPS service bindings.

use super::{sanitize_line, HumanFormatter};
use crate::abuse::AbuseReport;
use crate::doctor::{CheckStatus, DoctorReport};
use crate::evidence::EvidenceBundle;
use crate::mailreport::{MailReport, MailReportSummary};
use crate::output::reports;
use crate::parked::{ParkedReport, SiteUse};
use crate::portfolio::PortfolioReport;
use crate::stack::StackReport;
use crate::svcb::ServiceReport;
use crate::sweep::{SweepReport, SweepState};
use crate::zone::{ZoneCheckReport, ZoneDiffKind};

impl HumanFormatter {
    /// `seer doctor`: one line per check, then the overall verdict. Details
    /// can carry error text from a remote server, so they are sanitized.
    pub(super) fn format_doctor(&self, report: &DoctorReport) -> String {
        let status = |s: CheckStatus| match s {
            CheckStatus::Pass => self.success("PASS"),
            CheckStatus::Warn => self.warning("WARN"),
            CheckStatus::Fail => self.error("FAIL"),
        };
        let mut out = vec![self.header("Doctor report")];
        for check in &report.checks {
            let latency = check
                .latency_ms
                .map(|ms| format!(" ({ms}ms)"))
                .unwrap_or_default();
            out.push(format!(
                "  {} {:<16} {}{latency}",
                status(check.status),
                sanitize_line(&check.name),
                sanitize_line(&check.detail),
            ));
        }
        out.push(String::new());
        out.push(format!("Overall: {}", status(report.overall)));
        out.join("\n")
    }

    /// The dim, sanitized note lines every report ends with.
    fn push_notes(&self, out: &mut Vec<String>, notes: &[String]) {
        if notes.is_empty() {
            return;
        }
        out.push(String::new());
        for note in notes {
            out.push(format!("  {}", self.dim(&sanitize_line(note))));
        }
    }

    pub(super) fn format_abuse(&self, report: &AbuseReport) -> String {
        let mut out = vec![self.header(&format!(
            "Abuse contacts: {}",
            sanitize_line(&report.domain)
        ))];
        if report.contacts.is_empty() {
            out.push(self.warning("No abuse contact found"));
        }
        for contact in &report.contacts {
            let roles: Vec<&str> = contact.roles.iter().map(|r| r.as_str()).collect();
            out.push(format!(
                "  {}  {}",
                self.label(&roles.join(", ")),
                self.value(&sanitize_line(contact.name.as_deref().unwrap_or("unnamed"))),
            ));
            let mut rows = self.rows(&mut out, "      ");
            match &contact.email {
                Some(email) => rows.text("Email", email),
                None => rows.kv("Email", self.warning("none published")),
            }
            rows.opt("Phone", &contact.phone);
            rows.opt("Network", &contact.handle);
            rows.opt("Found via", &contact.found_via);
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }

    pub(super) fn format_parked(&self, report: &ParkedReport) -> String {
        let mut out = vec![self.header(&format!("Site use: {}", sanitize_line(&report.domain)))];
        let verdict = report.site_use.as_str();
        let styled = match report.site_use {
            SiteUse::Live => self.success(verdict),
            SiteUse::ForSale | SiteUse::Parked | SiteUse::Redirect => self.warning(verdict),
            SiteUse::Error | SiteUse::NoWeb => self.dim(verdict),
        };
        let mut rows = self.rows(&mut out, "  ");
        rows.kv("Verdict", styled);
        rows.opt("Final URL", &report.final_url);
        if let Some(status) = report.status {
            rows.text("HTTP status", &status.to_string());
        }
        rows.opt("Title", &report.title);
        rows.list("Evidence", &report.evidence);
        rows.list("Nameservers", &report.nameservers);
        out.join("\n")
    }

    pub(super) fn format_stack(&self, report: &StackReport) -> String {
        let mut out = vec![self.header(&format!("Providers: {}", sanitize_line(&report.domain)))];
        for layer in &report.layers {
            let providers = if layer.providers.is_empty() {
                self.dim("not recognized")
            } else {
                self.value(&layer.providers.join(", "))
            };
            out.push(format!(
                "  {}  {providers}",
                self.label(&format!("{:<4}", layer.layer.as_str()))
            ));
            let hosts: Vec<String> = layer.hosts.iter().map(|h| sanitize_line(h)).collect();
            out.push(format!("        {}", self.dim(&hosts.join(", "))));
            if let Some(network) = &layer.network {
                out.push(format!("        {}", self.dim(&sanitize_line(network))));
            }
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }

    pub(super) fn format_sweep(&self, report: &SweepReport) -> String {
        let mut out = vec![self.header(&format!("TLD sweep: {}", sanitize_line(&report.label)))];
        out.push(format!(
            "{} registered, {} available, {} unknown",
            self.value(&report.registered.to_string()),
            self.value(&report.available.to_string()),
            self.value(&report.unknown.to_string()),
        ));
        out.push(String::new());
        let width = report
            .entries
            .iter()
            .map(|e| e.domain.len())
            .max()
            .unwrap_or(0);
        for entry in &report.entries {
            let state = format!("{:<10}", entry.state.as_str());
            let state = match entry.state {
                SweepState::Registered => self.value(&state),
                SweepState::Available => self.success(&state),
                SweepState::Unknown => self.dim(&state),
            };
            let mut detail: Vec<String> = Vec::new();
            detail.extend(entry.registrar.iter().map(|r| sanitize_line(r)));
            detail.extend(entry.organization.iter().map(|o| sanitize_line(o)));
            detail.extend(
                entry
                    .expires
                    .map(|e| format!("expires {}", crate::dates::ymd(e))),
            );
            detail.extend(entry.detail.iter().map(|d| sanitize_line(d)));
            out.push(format!(
                "  {:<width$}  {state}  {}",
                sanitize_line(&entry.domain),
                self.dim(&detail.join(" · ")),
            ));
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }

    pub(super) fn format_portfolio(&self, report: &PortfolioReport) -> String {
        let s = &report.summary;
        let mut out = vec![self.header(&format!("Portfolio: {} domains", s.total))];
        let count = |n: usize| self.value(&n.to_string());
        let alarm = |n: usize| match n {
            0 => self.value("0"),
            n => self.error(&n.to_string()),
        };
        let mut rows = self.rows(&mut out, "  ");
        rows.kv(
            "Registered",
            format!(
                "{} ({} unregistered, {} failed)",
                count(s.registered),
                count(s.unregistered),
                count(s.failed)
            ),
        );
        rows.kv(
            "Expiry",
            format!(
                "{} expired, {} within 30 days, {} within 60, {} within 90",
                alarm(s.expired),
                alarm(s.expiring_30),
                count(s.expiring_60),
                count(s.expiring_90)
            ),
        );
        rows.kv(
            "Transfer lock",
            format!("{} locked, {} unlocked", count(s.locked), count(s.unlocked)),
        );
        rows.kv(
            "DNSSEC",
            format!("{} signed, {} unsigned", count(s.signed), count(s.unsigned)),
        );
        for (title, tallies) in [
            ("Registrars", &s.registrars),
            ("DNS providers", &s.dns_providers),
        ] {
            if tallies.is_empty() {
                continue;
            }
            out.push(String::new());
            out.push(format!("  {}:", self.label(title)));
            for tally in tallies {
                out.push(format!(
                    "    {:>4}  {}",
                    tally.count,
                    self.value(&sanitize_line(&tally.name))
                ));
            }
        }
        out.push(String::new());
        let width = report
            .domains
            .iter()
            .map(|d| d.domain.len())
            .max()
            .unwrap_or(0);
        for d in &report.domains {
            let status = match (&d.error, d.registered, d.expires, d.days_left) {
                (Some(error), ..) => self.warning(&sanitize_line(error)),
                (None, false, ..) => self.dim("not registered"),
                (None, true, Some(date), Some(days)) => self.format_expiry_status(date, days),
                (None, true, ..) => self.dim("no expiry date published"),
            };
            out.push(format!(
                "  {:<width$}  {status}  {}",
                sanitize_line(&d.domain),
                self.dim(&sanitize_line(d.registrar.as_deref().unwrap_or(""))),
            ));
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }

    pub(super) fn format_evidence(&self, bundle: &EvidenceBundle) -> String {
        let mut out = vec![self.header(&format!("Evidence: {}", sanitize_line(&bundle.domain)))];
        let mut rows = self.rows(&mut out, "  ");
        rows.text("Captured", &bundle.captured_at.to_string());
        let seal = if bundle.verify() {
            self.success("matches the content")
        } else {
            self.error("does not match the content")
        };
        rows.kv(
            "SHA-256",
            format!("{} ({seal})", self.value(&sanitize_line(&bundle.sha256))),
        );
        match &bundle.registration {
            Some(result) => {
                let registrar = result.registrar().unwrap_or_else(|| "unknown".into());
                let source = result.protocol().unwrap_or("availability check");
                rows.text("Registration", &format!("{registrar} (via {source})"));
            }
            None => rows.kv("Registration", self.warning("not captured")),
        }
        rows.text("DNS", &format!("{} records", bundle.dns.len()));
        match &bundle.certificate {
            Some(_) => rows.kv("Certificate", self.value("captured")),
            None => rows.kv("Certificate", self.warning("not captured")),
        }
        match &bundle.http {
            Some(http) => {
                rows.text("HTTP", &format!("{} from {}", http.status, http.final_url));
                rows.opt("Title", &http.title);
                rows.text(
                    "Body",
                    &format!("{} bytes, sha256 {}", http.body_bytes, http.body_sha256),
                );
            }
            None => rows.kv("HTTP", self.warning("not captured")),
        }
        rows.list("Not captured", &bundle.errors);
        out.join("\n")
    }

    pub(super) fn format_zone_check(&self, report: &ZoneCheckReport) -> String {
        let mut out = vec![self.header(&format!("Zone check: {}", sanitize_line(&report.origin)))];
        let against = report
            .nameserver
            .as_deref()
            .unwrap_or("the default resolver");
        out.push(format!(
            "{} of {} RRsets match {}",
            self.value(&report.matching.to_string()),
            self.value(&report.rrsets.to_string()),
            sanitize_line(against),
        ));
        if report.differences.is_empty() {
            out.push(self.success("No differences"));
        }
        for d in &report.differences {
            let kind = match d.kind {
                ZoneDiffKind::Missing => self.error("missing"),
                ZoneDiffKind::Differs => self.warning("differs"),
                ZoneDiffKind::Failed => self.dim("failed "),
            };
            out.push(format!(
                "  {kind}  {} {}",
                self.value(&sanitize_line(&d.name)),
                self.label(&d.record_type.to_string()),
            ));
            for value in &d.expected {
                out.push(format!(
                    "      {} {}",
                    self.dim("file"),
                    sanitize_line(value)
                ));
            }
            for value in &d.live {
                out.push(format!(
                    "      {} {}",
                    self.dim("live"),
                    sanitize_line(value)
                ));
            }
            if let Some(detail) = &d.detail {
                out.push(format!("      {}", self.dim(&sanitize_line(detail))));
            }
        }
        if !report.lint.is_empty() {
            out.push(String::new());
            out.push(format!("  {}:", self.label("Zone file problems")));
            for line in &report.lint {
                out.push(format!("    - {}", self.warning(&sanitize_line(line))));
            }
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }

    pub(super) fn format_mail_reports(&self, summary: &MailReportSummary) -> String {
        let mut out = vec![self.header(&format!("Mail reports: {} files", summary.files.len()))];
        let mut rows = self.rows(&mut out, "  ");
        if summary.dmarc_reports > 0 {
            rows.kv(
                "DMARC",
                format!(
                    "{} messages in {}, {} failing",
                    self.value(&summary.dmarc_messages.to_string()),
                    reports(summary.dmarc_reports),
                    match summary.dmarc_failing {
                        0 => self.success("0"),
                        n => self.error(&n.to_string()),
                    }
                ),
            );
        }
        if summary.tls_reports > 0 {
            rows.kv(
                "TLS",
                format!(
                    "{} sessions in {}, {} failed",
                    self.value(&(summary.tls_successful + summary.tls_failed).to_string()),
                    reports(summary.tls_reports),
                    match summary.tls_failed {
                        0 => self.success("0"),
                        n => self.error(&n.to_string()),
                    }
                ),
            );
        }
        if !summary.failing_sources.is_empty() {
            out.push(String::new());
            out.push(format!("  {}:", self.label("Sources failing DMARC")));
            for source in &summary.failing_sources {
                let from: Vec<String> = source
                    .header_from
                    .iter()
                    .map(|f| sanitize_line(f))
                    .collect();
                let reporters: Vec<String> =
                    source.reporters.iter().map(|r| sanitize_line(r)).collect();
                out.push(format!(
                    "    {:>7}  {}  {}",
                    source.count,
                    self.value(&sanitize_line(&source.source_ip)),
                    self.dim(&format!(
                        "as {} · seen by {}",
                        from.join(", "),
                        reporters.join(", ")
                    )),
                ));
            }
        }
        if !summary.tls_failure_types.is_empty() {
            out.push(String::new());
            out.push(format!("  {}:", self.label("TLS failures")));
            for (kind, count) in &summary.tls_failure_types {
                out.push(format!(
                    "    {count:>7}  {}",
                    self.value(&sanitize_line(kind))
                ));
            }
        }
        out.push(String::new());
        for file in &summary.files {
            let detail = match (&file.report, &file.error) {
                (Some(MailReport::Dmarc(r)), _) => format!(
                    "DMARC  {} about {}: {} messages, {} failing",
                    sanitize_line(&r.org),
                    sanitize_line(&r.domain),
                    r.messages,
                    r.failing
                ),
                (Some(MailReport::TlsRpt(r)), _) => format!(
                    "TLS    {}: {} sessions, {} failed",
                    sanitize_line(&r.org),
                    r.successful + r.failed,
                    r.failed
                ),
                (None, error) => {
                    self.warning(&sanitize_line(error.as_deref().unwrap_or("not read")))
                }
            };
            // A repeat of an earlier report keeps its numbers and says so.
            let note = match (&file.report, &file.error) {
                (Some(_), Some(error)) => format!("  {}", self.warning(&sanitize_line(error))),
                _ => String::new(),
            };
            out.push(format!(
                "  {}  {detail}{note}",
                self.dim(&sanitize_line(&file.file))
            ));
        }
        out.join("\n")
    }

    pub(super) fn format_service(&self, report: &ServiceReport) -> String {
        let mut out =
            vec![self.header(&format!("HTTPS service: {}", sanitize_line(&report.domain)))];
        let yes_no = |on: bool, yes: &str, no: &str| {
            if on {
                self.success(yes)
            } else {
                self.dim(no)
            }
        };
        let mut rows = self.rows(&mut out, "  ");
        rows.kv(
            "HTTP/3",
            match (report.http3_in_dns, report.http3_in_alt_svc) {
                (true, true) => self.success("advertised in DNS and Alt-Svc"),
                (true, false) => self.success("advertised in DNS"),
                (false, true) => self.warning("advertised in Alt-Svc only"),
                (false, false) => self.dim("not advertised"),
            },
        );
        rows.kv(
            "ECH",
            yes_no(report.ech, "configuration published", "not published"),
        );
        rows.opt("Alt-Svc", &report.alt_svc);
        for b in &report.bindings {
            let mut parts = vec![format!("{} {}", b.priority, sanitize_line(&b.target))];
            if b.is_alias() {
                parts.push("(alias)".to_string());
            }
            if !b.alpn.is_empty() {
                parts.push(format!("alpn {}", sanitize_line(&b.alpn.join(","))));
            }
            parts.extend(b.port.map(|p| format!("port {p}")));
            let hints: Vec<&str> = b
                .ipv4_hints
                .iter()
                .chain(&b.ipv6_hints)
                .map(String::as_str)
                .collect();
            if !hints.is_empty() {
                parts.push(format!("hints {}", sanitize_line(&hints.join(","))));
            }
            out.push(format!(
                "  {}  {}",
                self.label("HTTPS"),
                self.value(&parts.join("  "))
            ));
        }
        self.push_notes(&mut out, &report.notes);
        out.join("\n")
    }
}
