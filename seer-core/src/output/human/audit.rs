//! Human (colored) renderer for the security audit.

use super::{sanitize_line, HumanFormatter};
use crate::audit::{
    AuditReport, AuditSummary, Category, CategoryState, CheckStatus, EstateReport, Severity,
};
use crate::grade::Letter;
use crate::output::{
    audit_cap, audit_gate, baseline_advice, check_coverage, letter_emphasis, score_gain,
    severity_emphasis, Emphasis,
};

impl HumanFormatter {
    /// A letter colored by its band ([`letter_emphasis`]).
    fn letter(&self, letter: Letter) -> String {
        self.emphasize(letter.as_str(), letter_emphasis(letter))
    }

    fn severity(&self, severity: Severity) -> String {
        let label = severity.as_str().to_ascii_uppercase();
        match severity_emphasis(severity) {
            Emphasis::Neutral => self.dim(&label),
            emphasis => self.emphasize(&label, emphasis),
        }
    }

    /// `B (84/100)  1 high, 2 medium`, or why there is no grade.
    fn summary_line(&self, s: &AuditSummary) -> String {
        let grade = match (s.grade, s.score) {
            (Some(letter), Some(score)) => format!("{} ({score}/100)", self.letter(letter)),
            _ => self.dim("not graded"),
        };
        let counts: Vec<String> = [
            (s.critical, "critical"),
            (s.high, "high"),
            (s.medium, "medium"),
            (s.low, "low"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect();
        let counts = if counts.is_empty() {
            self.dim("no findings above info")
        } else {
            counts.join(", ")
        };
        let partial = if s.complete { "" } else { "  (incomplete)" };
        format!("{grade}  {counts}{partial}")
    }

    pub(super) fn format_estate(&self, report: &EstateReport) -> String {
        let mut out =
            vec![self.header(&format!("Estate audit: {}", sanitize_line(&report.domain)))];
        let worst = report
            .worst
            .map_or_else(|| self.dim("not graded"), |l| self.letter(l));
        let verdict = if report.passed {
            self.success("passed")
        } else {
            self.error("failed")
        };
        let mut rows = self.rows(&mut out, "");
        rows.kv("Worst grade", worst);
        rows.kv("Gate", verdict);
        rows.kv(
            "Hosts",
            format!(
                "{} audited beside the domain ({} live of {} in the certificate logs)",
                report.hosts.len(),
                report.hosts_live,
                report.hosts_found
            ),
        );
        if !report.complete {
            rows.kv(
                "Completeness",
                self.warning("incomplete — some checks or hosts did not finish"),
            );
        }
        if report.truncated {
            rows.kv("Coverage", self.warning("partial — see notes"));
        }

        out.push(String::new());
        out.push(self.label("Hosts"));
        let mut rows = self.rows(&mut out, "  ");
        rows.kv(&report.apex.domain, self.summary_line(&report.apex));
        for host in &report.hosts {
            rows.kv(&host.domain, self.summary_line(host));
        }

        if !report.findings.is_empty() {
            out.push(String::new());
            out.push(self.label("Findings"));
            for f in &report.findings {
                out.push(format!(
                    "  {} {} {}",
                    self.severity(f.severity),
                    sanitize_line(&f.title),
                    self.dim(&format!("[{}]", f.id))
                ));
                let hosts: Vec<String> = f.hosts.iter().map(|h| sanitize_line(h)).collect();
                out.push(format!("      {}", self.dim(&hosts.join(", "))));
            }
        }
        if !report.notes.is_empty() {
            out.push(String::new());
            for note in &report.notes {
                out.push(format!("  {}", self.dim(&sanitize_line(note))));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_audit(&self, report: &AuditReport) -> String {
        let mut out =
            vec![self.header(&format!("Security audit: {}", sanitize_line(&report.host)))];

        let overall = match &report.overall {
            Some(o) => {
                let mut s = format!("{} ({}/100)", self.letter(o.letter), o.score);
                if let Some(cap) = audit_cap(o) {
                    s.push_str(&format!(" {}", self.dim(&format!("[{cap}]"))));
                }
                s
            }
            None => self.dim("not graded (no check completed)"),
        };
        let strip = report
            .categories
            .iter()
            .map(|c| {
                let grade = match (c.state, c.letter) {
                    (CategoryState::Graded, Some(l)) => self.letter(l),
                    (CategoryState::NotApplicable, _) => self.dim("n/a"),
                    _ => self.dim("?"),
                };
                match check_coverage(c) {
                    Some(cov) => format!(
                        "{} {} {}",
                        c.category.label(),
                        grade,
                        self.dim(&format!("({cov})"))
                    ),
                    None => format!("{} {}", c.category.label(), grade),
                }
            })
            .collect::<Vec<_>>()
            .join("  ");

        let mut rows = self.rows(&mut out, "");
        rows.kv("Overall", overall);
        rows.kv("Categories", strip);
        if !report.complete {
            rows.kv(
                "Completeness",
                self.warning("incomplete — some checks did not finish (see below)"),
            );
        }
        if let Some(gate) = audit_gate(report) {
            let verdict = if report.passed {
                self.success("passed")
            } else {
                self.error("failed")
            };
            rows.kv("Gate", format!("{gate} — {verdict}"));
        }

        if let Some(diff) = &report.baseline {
            let summary = format!(
                "{} new, {} resolved, {} unchanged since {}",
                diff.new.len(),
                diff.resolved.len(),
                diff.unchanged,
                crate::dates::ymd(diff.recorded_at)
            );
            // Counts only: the verdict is the Gate row's, in words. Color
            // here was its sole carrier, lost when piped or under NO_COLOR.
            rows.kv("Baseline", self.value(&summary));
            for (label, keys) in [("New", &diff.new), ("Resolved", &diff.resolved)] {
                if !keys.is_empty() {
                    let ids: Vec<&str> = keys.iter().map(|k| k.id.as_str()).collect();
                    rows.kv(label, self.value(&sanitize_line(&ids.join(", "))));
                }
            }
            for advice in baseline_advice(report) {
                rows.kv("Note", self.warning(&advice));
            }
        }

        if !report.top_fixes.is_empty() {
            out.push(String::new());
            out.push(self.label("Biggest wins"));
            for g in &report.top_fixes {
                out.push(format!(
                    "  {} {} {}",
                    self.value(&score_gain(g)),
                    sanitize_line(&g.title),
                    self.dim(&format!("({})", g.id))
                ));
            }
        }

        if report.findings.is_empty() {
            out.push(String::new());
            out.push(self.success("No findings."));
        }
        for category in Category::ALL {
            let findings: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.category == category)
                .collect();
            if findings.is_empty() {
                continue;
            }
            out.push(String::new());
            out.push(self.label(category.label()));
            for f in findings {
                out.push(format!(
                    "  [{}] {} {}",
                    self.severity(f.severity),
                    sanitize_line(&f.title),
                    self.dim(&format!("({})", f.id))
                ));
                if f.host != report.host && f.host != report.domain {
                    out.push(format!(
                        "      host: {}",
                        self.value(&sanitize_line(&f.host))
                    ));
                }
                if let Some(e) = &f.evidence {
                    out.push(format!("      evidence: {}", self.value(&sanitize_line(e))));
                }
                if let Some(r) = &f.remediation {
                    out.push(format!("      fix: {}", sanitize_line(r)));
                }
            }
        }

        let skipped: Vec<(&str, &str, &str)> = report
            .runs
            .iter()
            .filter_map(|r| match &r.status {
                CheckStatus::Ran => None,
                CheckStatus::Incomplete { reason } => {
                    Some((r.check, "incomplete", reason.as_str()))
                }
                CheckStatus::NotApplicable { reason } if reason == crate::audit::OPT_IN => None,
                CheckStatus::NotApplicable { reason } => Some((r.check, "n/a", reason.as_str())),
            })
            .collect();
        if !skipped.is_empty() {
            out.push(String::new());
            out.push(self.label("Not run:"));
            for (check, word, reason) in skipped {
                out.push(format!(
                    "  {} — {}: {}",
                    check,
                    word,
                    self.dim(&sanitize_line(reason))
                ));
            }
        }
        let opt_ins = report.opt_ins_not_run();
        if !opt_ins.is_empty() {
            out.push(String::new());
            out.push(format!(
                "{} {}",
                self.label("Opt-in checks not run:"),
                opt_ins.join(", ")
            ));
            out.push(format!("  {}", self.dim(crate::output::AUDIT_OPT_IN_HINT)));
        }
        out.join("\n")
    }
}
