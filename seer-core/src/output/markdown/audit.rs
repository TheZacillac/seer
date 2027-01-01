//! Markdown renderer for the security audit.

use super::{heading, table_header, Bullets, MarkdownFormatter, MdCode, MdCodeCell, MdSafe};
use crate::audit::{AuditReport, AuditSummary, CategoryState, CheckStatus, EstateReport};
use crate::output::{audit_cap, audit_gate, baseline_advice, check_coverage, score_gain};

impl MarkdownFormatter {
    pub(super) fn format_estate(&self, report: &EstateReport) -> String {
        let mut out = heading(format!("## Estate audit: {}", MdSafe(&report.domain)));
        let mut b = Bullets(&mut out);
        match report.worst {
            Some(l) => b.raw("Worst grade", format_args!("**{}**", l.as_str())),
            None => b.raw("Worst grade", "not graded"),
        }
        b.raw("Gate", if report.passed { "passed" } else { "failed" });
        b.raw(
            "Hosts",
            format_args!(
                "{} audited beside the domain ({} live of {} in the certificate logs)",
                report.hosts.len(),
                report.hosts_live,
                report.hosts_found
            ),
        );
        if !report.complete {
            b.raw(
                "Completeness",
                "incomplete — some checks or hosts did not finish",
            );
        }
        if report.truncated {
            b.raw("Coverage", "partial — see notes");
        }

        out.push(String::new());
        table_header(
            &mut out,
            &[
                "Host", "Grade", "Critical", "High", "Medium", "Low", "Complete",
            ],
        );
        let row = |s: &AuditSummary| {
            let grade = match (s.grade, s.score) {
                (Some(letter), Some(score)) => format!("{} ({score})", letter.as_str()),
                _ => "—".to_string(),
            };
            format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                MdSafe(&s.domain),
                grade,
                s.critical,
                s.high,
                s.medium,
                s.low,
                if s.complete { "yes" } else { "no" }
            )
        };
        out.push(row(&report.apex));
        out.extend(report.hosts.iter().map(row));

        if !report.findings.is_empty() {
            out.extend([String::new(), "### Findings".to_string(), String::new()]);
            table_header(&mut out, &["Severity", "Finding", "Id", "Hosts"]);
            for f in &report.findings {
                let hosts: Vec<String> = f.hosts.iter().map(|h| MdSafe(h).to_string()).collect();
                out.push(format!(
                    "| {} | {} | {} | {} |",
                    f.severity.as_str(),
                    MdSafe(&f.title),
                    MdCodeCell(&f.id),
                    hosts.join(", ")
                ));
            }
        }
        if !report.notes.is_empty() {
            out.push(String::new());
            for note in &report.notes {
                out.push(format!("- {}", MdSafe(note)));
            }
        }
        out.join("\n")
    }

    pub(super) fn format_audit(&self, report: &AuditReport) -> String {
        let mut out = heading(format!("## Security audit: {}", MdSafe(&report.host)));
        let mut b = Bullets(&mut out);
        match &report.overall {
            Some(o) => {
                let cap = audit_cap(o).map(|c| format!(" — {c}")).unwrap_or_default();
                b.raw(
                    "Overall",
                    format_args!("**{}** ({}/100){}", o.letter.as_str(), o.score, cap),
                );
            }
            None => b.raw("Overall", "not graded (no check completed)"),
        }
        if !report.complete {
            b.raw("Completeness", "incomplete — some checks did not finish");
        }
        if let Some(gate) = audit_gate(report) {
            let verdict = if report.passed { "passed" } else { "failed" };
            b.raw("Gate", format_args!("{gate} — {verdict}"));
        }
        if let Some(diff) = &report.baseline {
            b.raw(
                "Baseline",
                format_args!(
                    "{} new, {} resolved, {} unchanged since {}",
                    diff.new.len(),
                    diff.resolved.len(),
                    diff.unchanged,
                    crate::dates::ymd(diff.recorded_at)
                ),
            );
            for (label, keys) in [("New", &diff.new), ("Resolved", &diff.resolved)] {
                let ids: Vec<String> = keys.iter().map(|k| k.id.clone()).collect();
                b.code_list(label, &ids);
            }
            for advice in baseline_advice(report) {
                b.raw("Note", advice);
            }
        }

        out.push(String::new());
        table_header(&mut out, &["Category", "Grade", "Checks"]);
        for c in &report.categories {
            let grade = match (c.state, c.letter) {
                (CategoryState::Graded, Some(l)) => l.as_str(),
                (CategoryState::NotApplicable, _) => "n/a",
                _ => "?",
            };
            out.push(format!(
                "| {} | {} | {} |",
                c.category.label(),
                grade,
                check_coverage(c).unwrap_or_default()
            ));
        }

        if !report.top_fixes.is_empty() {
            out.extend([String::new(), "### Biggest wins".to_string(), String::new()]);
            for g in &report.top_fixes {
                out.push(format!(
                    "- {} — {} (`{}`)",
                    score_gain(g),
                    MdSafe(&g.title),
                    MdCode(g.id)
                ));
            }
        }

        out.extend([String::new(), "### Findings".to_string(), String::new()]);
        if report.findings.is_empty() {
            out.push("No findings.".to_string());
        } else {
            table_header(
                &mut out,
                &["Severity", "Category", "Finding", "Host", "Evidence", "Fix"],
            );
            for f in &report.findings {
                out.push(format!(
                    "| {} | {} | {} (`{}`) | {} | {} | {} |",
                    f.severity.as_str(),
                    f.category.label(),
                    MdSafe(&f.title),
                    MdCodeCell(f.id),
                    MdSafe(&f.host),
                    MdSafe(f.evidence.as_deref().unwrap_or("")),
                    MdSafe(f.remediation.as_deref().unwrap_or("")),
                ));
            }
        }

        let skipped: Vec<String> = report
            .runs
            .iter()
            .filter_map(|r| match &r.status {
                CheckStatus::Ran => None,
                CheckStatus::Incomplete { reason } => Some(format!(
                    "- `{}` — incomplete: {}",
                    MdCode(r.check),
                    MdSafe(reason)
                )),
                CheckStatus::NotApplicable { reason } if reason == crate::audit::OPT_IN => None,
                CheckStatus::NotApplicable { reason } => {
                    Some(format!("- `{}` — n/a: {}", MdCode(r.check), MdSafe(reason)))
                }
            })
            .collect();
        if !skipped.is_empty() {
            out.extend([String::new(), "### Not run".to_string(), String::new()]);
            out.extend(skipped);
        }
        let opt_ins = report.opt_ins_not_run();
        if !opt_ins.is_empty() {
            let names: Vec<String> = opt_ins.iter().map(|c| format!("`{}`", MdCode(c))).collect();
            out.extend([
                String::new(),
                format!("**Opt-in checks not run:** {}", names.join(", ")),
                String::new(),
                MdSafe(crate::output::AUDIT_OPT_IN_HINT).to_string(),
            ]);
        }
        out.join("\n")
    }
}
