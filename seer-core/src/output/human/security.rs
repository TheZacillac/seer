//! Human (colored) renderers for the security/intelligence report types:
//! drift, email posture, standalone CAA, confusables, and classified
//! subdomains.

use super::{sanitize_line, HumanFormatter};
use crate::caa::CaaPolicy;
use crate::confusables::ConfusableReport;
use crate::dnsbl::BlocklistReport;
use crate::drift::DriftReport;
use crate::headers::HeaderReport;
use crate::output::{confusables_failed, grade_emphasis, subdomain_status_label, takeover_label};
use crate::posture::{EmailPosture, PostureVerdict};
use crate::routing::{RoutingReport, RpkiStatus};
use crate::subdomains::{SubdomainBaselineDiff, SubdomainClassification, SubdomainStatus};
use crate::takeover::{TakeoverReport, TakeoverVerdict};

impl HumanFormatter {
    /// Colors a posture/header verdict token by strength, so both security
    /// reports read identically.
    fn verdict(&self, verdict: PostureVerdict) -> String {
        let label = verdict.as_str();
        match verdict {
            PostureVerdict::Strict => self.success(label),
            PostureVerdict::Moderate | PostureVerdict::Weak | PostureVerdict::Unknown => {
                self.warning(label)
            }
            PostureVerdict::Present => self.value(label),
            PostureVerdict::Absent => self.error(label),
        }
    }

    pub(super) fn format_drift(&self, report: &DriftReport) -> String {
        let mut out = vec![self.header(&format!("Drift: {}", sanitize_line(&report.domain)))];
        if let Some(reason) = &report.inconclusive {
            out.push(self.warning(&format!("Not compared: {}", sanitize_line(reason))));
        } else if report.changes.is_empty() {
            out.push(self.success("No changes since the previous snapshot"));
        } else {
            for c in &report.changes {
                let old = c.old.as_deref().unwrap_or("(none)");
                let new = c.new.as_deref().unwrap_or("(none)");
                out.push(format!(
                    "{}: {} {} {}",
                    self.label(&sanitize_line(&c.field)),
                    self.dim(&sanitize_line(old)),
                    self.warning("→"),
                    self.value(&sanitize_line(new)),
                ));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_subdomain_baseline_diff(&self, report: &SubdomainBaselineDiff) -> String {
        let mut out = vec![self.header(&format!(
            "Subdomain diff: {}",
            sanitize_line(&report.domain)
        ))];

        if report.baseline_missing {
            // Neutral phrasing: the CLI/REPL note carries the actionable
            // "--record" hint (it knows whether a baseline was just recorded).
            out.push(self.warning("No stored baseline to compare against (first run)"));
            return out.join("\n");
        }

        if let Some(at) = report.baseline_recorded_at {
            let at = self.value(&at.strftime("%Y-%m-%d %H:%M UTC").to_string());
            self.rows(&mut out, "").kv("Baseline recorded", at);
        }
        if report.baseline_truncated {
            out.push(self.warning(
                "Baseline came from truncated enumerations — added names may be long-standing \
                 (not counted as new until a complete run is recorded)",
            ));
        }
        out.push(format!(
            "{} added, {} removed, {} unchanged",
            self.value(&report.added.len().to_string()),
            self.value(&report.removed.len().to_string()),
            self.value(&report.unchanged_count.to_string()),
        ));

        if report.added.is_empty() && report.removed.is_empty() {
            out.push(self.success("No changes since the baseline"));
            return out.join("\n");
        }

        if !report.added.is_empty() {
            out.push(String::new());
            out.push(self.label("Added:"));
            for name in &report.added {
                out.push(format!(
                    "  {} {}",
                    self.warning("+"),
                    self.value(&sanitize_line(name))
                ));
            }
        }
        if !report.removed.is_empty() {
            out.push(String::new());
            // Removals are informational: CT logs are append-mostly, so a
            // vanished name usually means source flakiness (see baseline.rs).
            out.push(self.label("Removed (informational — often CT source flakiness):"));
            for name in &report.removed {
                out.push(format!(
                    "  {} {}",
                    self.dim("-"),
                    self.dim(&sanitize_line(name))
                ));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_posture(&self, posture: &EmailPosture) -> String {
        let mut out = vec![self.header(&format!(
            "Email posture: {}",
            sanitize_line(&posture.domain)
        ))];

        let line = |name: &str, verdict: PostureVerdict, detail: Option<&str>| {
            let base = format!("{}: {}", self.label(name), self.verdict(verdict));
            let detail = match verdict {
                PostureVerdict::Unknown => Some("(lookup failed)"),
                _ => detail,
            };
            match detail {
                Some(d) if !d.is_empty() => format!("{base} {}", self.dim(&sanitize_line(d))),
                _ => base,
            }
        };

        out.push(line(
            "SPF",
            posture.spf.verdict,
            posture
                .spf
                .all_qualifier
                .as_ref()
                .map(|q| match posture.spf.dns_lookups {
                    Some(n) => format!("{q}all ({n}/10 DNS lookups)"),
                    None => format!("{q}all"),
                })
                .as_deref(),
        ));
        for include in &posture.spf.includes {
            let cost = match include.lookups {
                Some(1) => "1 lookup".to_string(),
                Some(n) => format!("{n} lookups"),
                None => "not readable".to_string(),
            };
            let via = include
                .via
                .as_deref()
                .map(|v| format!(" via {}", sanitize_line(v)))
                .unwrap_or_default();
            out.push(format!(
                "      {} {}{}",
                self.value(&sanitize_line(&include.name)),
                self.dim(&cost),
                self.dim(&via),
            ));
        }
        out.push(line(
            "DMARC",
            posture.dmarc.verdict,
            posture
                .dmarc
                .policy
                .as_deref()
                .map(|p| format!("p={p}"))
                .as_deref(),
        ));
        out.push(line("MTA-STS", posture.mta_sts.verdict, None));
        out.push(line("TLS-RPT", posture.tls_rpt.verdict, None));
        out.push(line("BIMI", posture.bimi.verdict, None));
        out.push(line(
            "DANE",
            posture.dane.verdict,
            Some(&format!("{} TLSA record(s)", posture.dane.records.len())),
        ));

        if !posture.notes.is_empty() {
            out.push(String::new());
            out.push(self.label("Advisories:"));
            for note in &posture.notes {
                out.push(format!("  {} {}", self.warning("•"), sanitize_line(note)));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_headers(&self, report: &HeaderReport) -> String {
        let mut out = vec![self.header(&format!(
            "HTTP security headers: {}",
            sanitize_line(&report.domain)
        ))];

        // Colored by band, so the headline verdict reads at a glance.
        let grade = self.emphasize(&report.grade, grade_emphasis(&report.grade));
        let score = self.value(&report.score.to_string());
        let url = self.value(&sanitize_line(&report.url));
        let status = self.dim(&format!("[HTTP {}]", report.status));
        let mut rows = self.rows(&mut out, "");
        rows.kv("Grade", format!("{grade} ({score}/100)"));
        if let Some(p) = &report.hsts_preload {
            let summary = p.summary();
            let summary = if p.eligible {
                self.success(&summary)
            } else if p.requested {
                self.warning(&summary)
            } else {
                self.value(&summary)
            };
            rows.kv("HSTS preload", summary);
        }
        rows.kv("URL", format!("{url} {status}"));
        if report.redirects > 0 {
            rows.kv(
                "Redirects followed",
                self.value(&report.redirects.to_string()),
            );
        }

        out.push(String::new());
        for finding in &report.headers {
            let mut line = format!(
                "{}: {}",
                self.label(&sanitize_line(&finding.header)),
                self.verdict(finding.verdict),
            );
            if let Some(value) = &finding.value {
                line.push_str(&format!(" {}", self.dim(&sanitize_line(value))));
            }
            out.push(line);
        }

        if !report.cookies.is_empty() {
            out.push(String::new());
            out.push(self.label("Cookies:"));
            for cookie in &report.cookies {
                let flags = [
                    ("Secure", cookie.secure),
                    ("HttpOnly", cookie.http_only),
                    ("SameSite", cookie.same_site.is_some()),
                ]
                .iter()
                .map(|(name, set)| {
                    if *set {
                        self.success(name)
                    } else {
                        self.error(&format!("no {name}"))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
                out.push(format!(
                    "  {} [{}] {}",
                    self.value(&sanitize_line(&cookie.name)),
                    self.verdict(cookie.verdict),
                    self.dim(&flags),
                ));
            }
        }

        if !report.disclosures.is_empty() {
            out.push(String::new());
            out.push(self.label("Disclosed software:"));
            for d in &report.disclosures {
                let value = sanitize_line(&d.value);
                out.push(format!(
                    "  {}: {}",
                    self.dim(&sanitize_line(&d.header)),
                    if d.versioned {
                        self.warning(&value)
                    } else {
                        self.value(&value)
                    },
                ));
            }
        }

        if !report.notes.is_empty() {
            out.push(String::new());
            out.push(self.label("Advisories:"));
            for note in &report.notes {
                out.push(format!("  {} {}", self.warning("•"), sanitize_line(note)));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_takeover(&self, report: &TakeoverReport) -> String {
        let mut out =
            vec![self.header(&format!("Takeover scan: {}", sanitize_line(&report.domain)))];

        out.push(format!(
            "{} host(s) checked — {} vulnerable, {} potential",
            self.value(&report.hosts_checked.to_string()),
            if report.vulnerable > 0 {
                self.error(&report.vulnerable.to_string())
            } else {
                self.success("0")
            },
            if report.potential > 0 {
                self.warning(&report.potential.to_string())
            } else {
                self.success("0")
            },
        ));
        if report.inconclusive > 0 {
            out.push(self.warning(&format!(
                "{} host(s) could not be checked",
                report.inconclusive
            )));
        }
        if report.hosts_skipped > 0 {
            out.push(self.warning(&format!(
                "{} more host(s) exceeded the scan cap and were not examined",
                report.hosts_skipped
            )));
        }

        if !report.findings.is_empty() {
            out.push(String::new());
            for f in &report.findings {
                let label = takeover_label(f.verdict);
                let verdict = match f.verdict {
                    TakeoverVerdict::Vulnerable => self.error(label),
                    TakeoverVerdict::Potential => self.warning(label),
                    TakeoverVerdict::Inconclusive => self.dim(label),
                    TakeoverVerdict::Safe => self.success(label),
                };
                let mut line = format!("{}  [{}]", self.value(&sanitize_line(&f.host)), verdict);
                if let Some(provider) = &f.provider {
                    line.push_str(&format!("  {}", self.dim(&sanitize_line(provider))));
                }
                out.push(line);
                if let Some(cname) = &f.cname {
                    out.push(format!(
                        "    {} {}",
                        self.label("CNAME →"),
                        self.dim(&sanitize_line(cname)),
                    ));
                }
                // The matched fingerprint is the evidence for a VULNERABLE
                // claim — always show it so the finding can be verified.
                if let Some(evidence) = &f.evidence {
                    out.push(format!(
                        "    {} {}",
                        self.label("Evidence:"),
                        self.error(&sanitize_line(evidence)),
                    ));
                }
                if let Some(note) = &f.probe_note {
                    out.push(format!("    {}", self.dim(&sanitize_line(note))));
                }
            }
        }

        if !report.notes.is_empty() {
            out.push(String::new());
            for note in &report.notes {
                out.push(format!("{} {}", self.warning("•"), sanitize_line(note)));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_caa(&self, policy: &CaaPolicy) -> String {
        let mut out = vec![self.header("CAA Policy")];
        out.extend(self.render_caa_block(policy, ""));
        let mut rows = self.rows(&mut out, "  ");
        if !policy.iodef.is_empty() {
            rows.text("iodef (incident reporting)", &policy.iodef.join(", "));
        }
        if let Some(note) = &policy.wildcard_note {
            rows.kv("Wildcard", self.warning(&sanitize_line(note)));
        }
        self.push_caa_note_footer(&mut out, policy);
        out.join("\n")
    }

    pub(super) fn format_blocklists(&self, report: &BlocklistReport) -> String {
        let mut out = vec![self.header(&format!("Blocklists: {}", sanitize_line(&report.domain)))];
        let addresses = report.targets.len().saturating_sub(1);
        let verdict = if report.listed {
            self.error(&format!("{} listing(s)", report.listings.len()))
        } else if report.lists_checked == 0 {
            self.warning("unknown — no list could be asked")
        } else {
            self.success("not listed")
        };
        let mut rows = self.rows(&mut out, "  ");
        rows.kv("Status", verdict);
        rows.kv(
            "Checked",
            self.value(&format!(
                "{addresses} address(es) and the domain, on {} list(s)",
                report.lists_checked
            )),
        );
        if !report.listings.is_empty() {
            let mut listed = rows.section("Listings");
            for l in &report.listings {
                let host = report
                    .targets
                    .iter()
                    .find(|t| t.value == l.target)
                    .and_then(|t| t.host.as_deref().map(|h| (t.role.as_str(), h)));
                let whose = match host {
                    Some((role, host)) => format!(" ({role} {})", sanitize_line(host)),
                    None => String::new(),
                };
                listed.push(format!(
                    "    {}{}  {}  {}",
                    self.error(&sanitize_line(&l.target)),
                    self.dim(&whose),
                    self.value(&sanitize_line(&l.list)),
                    self.dim(&sanitize_line(&l.codes.join(", "))),
                ));
            }
        }
        if !report.unavailable.is_empty() {
            let mut skipped = rows.section("Not answered");
            for u in &report.unavailable {
                skipped.push(format!(
                    "    {}  {}",
                    self.warning(&sanitize_line(&u.list)),
                    self.dim(&sanitize_line(&u.reason)),
                ));
            }
        }
        if !report.notes.is_empty() {
            let mut notes = rows.section("Notes");
            for note in &report.notes {
                notes.push(format!("    {}", self.dim(&sanitize_line(note))));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_routing(&self, report: &RoutingReport) -> String {
        let mut out = vec![self.header(&format!("Routing: {}", sanitize_line(&report.domain)))];
        if report.addresses.is_empty() {
            out.push(self.warning("No public addresses found"));
        }
        for a in &report.addresses {
            let roles: Vec<&str> = a.roles.iter().map(|r| r.as_str()).collect();
            let rpki = match a.rpki {
                RpkiStatus::Valid => self.success("RPKI valid"),
                RpkiStatus::Invalid => self.error("RPKI invalid"),
                RpkiStatus::NotFound => self.warning("no ROA"),
                RpkiStatus::Unknown => self.dim("RPKI unknown"),
            };
            let origin = match &a.origin {
                Some(o) => {
                    let name = o
                        .name
                        .as_deref()
                        .map(|n| format!(" {}", sanitize_line(n)))
                        .unwrap_or_default();
                    format!(
                        "{}  {}{}",
                        self.value(&sanitize_line(&o.prefix)),
                        self.value(&format!("AS{}", o.asn)),
                        self.dim(&name),
                    )
                }
                None => self.dim("no announcement found"),
            };
            out.push(format!(
                "  {}  [{}]  {}  {}",
                self.value(&a.address.to_string()),
                self.dim(&roles.join(", ")),
                origin,
                rpki,
            ));
            let hosts: Vec<String> = a.hosts.iter().map(|h| sanitize_line(h)).collect();
            out.push(format!("      {}", self.dim(&hosts.join(", "))));
        }
        if !report.notes.is_empty() {
            out.push(String::new());
            for note in &report.notes {
                out.push(format!("  {}", self.dim(&sanitize_line(note))));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_confusables(&self, report: &ConfusableReport) -> String {
        let mut out = vec![self.header(&format!("Look-alikes: {}", sanitize_line(&report.domain)))];
        out.push(format!(
            "{} candidates generated, {} registered",
            self.value(&report.candidates_generated.to_string()),
            self.value(&report.registered.len().to_string()),
        ));
        let failed = confusables_failed(report);
        if report.registered.is_empty() && failed.is_none() {
            out.push(self.success("No registered look-alikes found"));
        } else if !report.registered.is_empty() {
            out.push(String::new());
            for r in &report.registered {
                let created = r
                    .creation_date
                    .map(crate::dates::ymd)
                    .unwrap_or_else(|| "unknown".to_string());
                let registrar = r.registrar.as_deref().unwrap_or("-");
                out.push(format!(
                    "{}  [{}]  registered {}  via {}",
                    self.warning(&sanitize_line(&r.domain)),
                    self.dim(&sanitize_line(&r.technique)),
                    self.value(&created),
                    self.dim(&sanitize_line(registrar)),
                ));
            }
        }
        if let Some(note) = failed {
            out.push(self.warning(&note));
        }
        out.join("\n")
    }

    pub(super) fn format_subdomain_classification(
        &self,
        result: &SubdomainClassification,
    ) -> String {
        let mut out = vec![self.header(&format!("Subdomains: {}", sanitize_line(&result.domain)))];
        if result.wildcard_detected {
            out.push(
                self.warning(
                    "Wildcard DNS detected — some \"live\" verdicts may be zone wildcards",
                ),
            );
        }
        let live = result
            .subdomains
            .iter()
            .filter(|s| s.status == SubdomainStatus::Live)
            .count();
        out.push(format!(
            "{} names — {} live, {} takeover-risk",
            self.value(&result.subdomains.len().to_string()),
            self.value(&live.to_string()),
            self.value(
                &result
                    .subdomains
                    .iter()
                    .filter(|s| s.takeover_risk.is_some())
                    .count()
                    .to_string()
            ),
        ));
        if result.names_skipped > 0 {
            out.push(self.warning(&format!(
                "{} more names exceeded the classification cap and were not resolved",
                result.names_skipped
            )));
        }
        out.push(String::new());
        for s in &result.subdomains {
            let label = subdomain_status_label(s.status);
            let status = match s.status {
                SubdomainStatus::Live => self.success(label),
                SubdomainStatus::Dead => self.dim(label),
                SubdomainStatus::Wildcard | SubdomainStatus::Unknown => self.warning(label),
            };
            let mut line = format!("{}  [{}]", self.value(&sanitize_line(&s.name)), status);
            if let Some(cname) = &s.cname {
                line.push_str(&format!(
                    "  {} {}",
                    self.label("CNAME →"),
                    self.dim(&sanitize_line(cname))
                ));
            }
            if let Some(risk) = &s.takeover_risk {
                line.push_str(&format!(
                    "  {}",
                    self.error(&format!("takeover risk: {}", sanitize_line(risk)))
                ));
            }
            out.push(line);
        }
        out.join("\n")
    }
}
