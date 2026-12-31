//! The audit report in the two formats CI systems read: SARIF 2.1.0 (code
//! scanning) and JUnit XML (test reports). Both are pure functions of an
//! [`AuditReport`].
//!
//! With a baseline on the report, a finding the baseline accepts is
//! `unchanged` in SARIF and a passing test in JUnit, so both agree with the
//! gate ([`AuditReport::passed`]); JUnit also carries one `gate` test that
//! fails, with the reason, whenever the gate does (a grade below
//! `fail_under`, an ungraded audit). Evidence may be remote text: control
//! and invisible format (bidi, zero-width) characters are removed before it
//! is written, and JUnit output is XML-escaped.

use std::fmt::Write as _;

use serde_json::{json, Value};

use super::finding::{Category, CheckStatus, Finding, Severity};
use super::AuditReport;
use crate::validation::is_invisible_format;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_URI: &str = env!("CARGO_PKG_REPOSITORY");

/// Remote text made safe for one line of a report: control characters and
/// line breaks become spaces (XML 1.0 cannot carry most of them at all),
/// and invisible format characters, which can reorder what a reviewer
/// sees, are dropped.
fn clean(s: &str) -> String {
    s.chars()
        .filter(|&c| !is_invisible_format(c))
        .map(|c| match c {
            '\u{2028}' | '\u{2029}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// The SARIF fingerprint: id and host, plus the sorted subjects when there
/// are any, so two findings that differ only in what they cover stay two alerts.
fn fingerprint(f: &Finding) -> String {
    match sorted_subjects(f) {
        None => format!("{}:{}", f.id, f.host),
        Some(subjects) => format!("{}:{}:{subjects}", f.id, f.host),
    }
}

/// The fingerprint GitHub code scanning reads, `primaryLocationLineHash`
/// (it ignores every other key): a digest of [`fingerprint`] in the
/// `<hex>:<n>` form codeql-action writes, so the action keeps it instead of
/// hashing a source line, which a domain does not have.
fn line_hash(f: &Finding) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, fingerprint(f).as_bytes());
    let hex: String = digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{hex}:1")
}

/// The finding's subjects, sorted and comma-joined; `None` when it has none.
fn sorted_subjects(f: &Finding) -> Option<String> {
    if f.subjects.is_empty() {
        return None;
    }
    let mut subjects: Vec<&str> = f.subjects.iter().map(String::as_str).collect();
    subjects.sort_unstable();
    Some(subjects.join(","))
}

/// SARIF `level` for a severity.
fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// The `security-severity` score code-scanning UIs sort by (0.0–10.0).
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

fn message(f: &Finding) -> String {
    let mut text = format!("{} ({})", f.title, f.host);
    if let Some(evidence) = &f.evidence {
        let _ = write!(text, ": {}", clean(evidence));
    }
    text
}

impl AuditReport {
    /// True when the report has a baseline that accepts `f`.
    fn accepted(&self, f: &Finding) -> bool {
        self.baseline.as_ref().is_some_and(|b| !b.is_new(f))
    }

    /// The report as a SARIF 2.1.0 log: one rule per finding id, one result
    /// per finding, the host as its location.
    pub fn to_sarif(&self) -> Value {
        let mut rule_ids: Vec<&str> = Vec::new();
        let mut rules: Vec<Value> = Vec::new();
        let mut results: Vec<Value> = Vec::new();
        for f in &self.findings {
            let index = match rule_ids.iter().position(|id| *id == f.id) {
                Some(index) => index,
                None => {
                    rule_ids.push(f.id);
                    let rule = json!({
                        "id": f.id,
                        "name": f.id,
                        "shortDescription": { "text": f.title },
                        "fullDescription": { "text": f.title },
                        "help": { "text": f.remediation.as_deref().unwrap_or(&f.title) },
                        "defaultConfiguration": { "level": sarif_level(f.severity) },
                        "properties": {
                            "category": f.category.as_str(),
                            "severity": f.severity.as_str(),
                            "security-severity": security_severity(f.severity),
                            "tags": ["security", f.category.as_str()],
                        },
                    });
                    rules.push(rule);
                    rule_ids.len() - 1
                }
            };
            let mut result = json!({
                "ruleId": f.id,
                "ruleIndex": index,
                "level": sarif_level(f.severity),
                "message": { "text": message(f) },
                "locations": [{
                    // GitHub requires a region; a host has no lines, so it is line 1.
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.host },
                        "region": { "startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1 },
                    },
                    "logicalLocations": [{ "name": f.host, "kind": "resource" }],
                }],
                "partialFingerprints": {
                    "seerFinding/v1": fingerprint(f),
                    "primaryLocationLineHash": line_hash(f),
                },
            });
            if self.baseline.is_some() {
                result["baselineState"] = json!(if self.accepted(f) { "unchanged" } else { "new" });
            }
            results.push(result);
        }
        json!({
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": {
                    "name": "seer",
                    "informationUri": TOOL_URI,
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }},
                "results": results,
                "properties": {
                    "domain": self.domain,
                    "grade": self.overall.as_ref().map(|o| o.letter.to_string()),
                    "complete": self.complete,
                    "passed": self.passed,
                },
            }],
        })
    }

    /// The report as JUnit XML: one suite per category. Each check is a
    /// test (skipped when it was incomplete or did not apply) and each
    /// finding is a test that fails when it is above Info and not accepted
    /// by the baseline. A last `gate` suite holds one test that fails when
    /// the gate ([`AuditReport::passed`]) does.
    pub fn to_junit(&self) -> String {
        let mut suites: Vec<Suite> = Category::ALL
            .iter()
            .map(|&category| self.suite(category))
            .collect();
        suites.push(self.gate_suite());
        let total = |pick: fn(&Suite) -> usize| suites.iter().map(pick).sum::<usize>();
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        let _ = writeln!(
            out,
            "<testsuites name=\"seer audit {}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">",
            xml(&self.domain),
            total(|s| s.cases.len()),
            total(Suite::failures),
            total(Suite::skipped),
        );
        for suite in &suites {
            let _ = writeln!(
                out,
                "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">",
                suite.name,
                suite.cases.len(),
                suite.failures(),
                suite.skipped(),
            );
            for case in &suite.cases {
                case.write(&mut out, suite.name);
            }
            out.push_str("  </testsuite>\n");
        }
        out.push_str("</testsuites>\n");
        out
    }

    fn suite(&self, category: Category) -> Suite {
        let mut cases = Vec::new();
        for run in self.runs.iter().filter(|r| r.category == category) {
            let outcome = match &run.status {
                CheckStatus::Ran => Outcome::Passed(None),
                CheckStatus::Incomplete { reason } => {
                    Outcome::Skipped(format!("incomplete: {}", clean(reason)))
                }
                CheckStatus::NotApplicable { reason } => {
                    Outcome::Skipped(format!("not applicable: {}", clean(reason)))
                }
            };
            cases.push(Case {
                name: run.check.to_string(),
                outcome,
            });
        }
        for f in self.findings.iter().filter(|f| f.category == category) {
            let mut detail = message(f);
            if let Some(fix) = &f.remediation {
                let _ = write!(detail, "\nFix: {fix}");
            }
            let outcome = if f.severity == Severity::Info {
                Outcome::Passed(Some(detail))
            } else if self.accepted(f) {
                Outcome::Passed(Some(format!("accepted by the baseline\n{detail}")))
            } else {
                Outcome::Failed {
                    kind: f.severity.as_str(),
                    title: f.title.clone(),
                    detail,
                }
            };
            // The subjects too, as in `fingerprint`: two findings that differ
            // only in what they cover stay two test cases.
            cases.push(Case {
                name: match sorted_subjects(f) {
                    None => format!("{} [{}]", f.id, f.host),
                    Some(subjects) => format!("{} [{}] {subjects}", f.id, f.host),
                },
                outcome,
            });
        }
        Suite {
            name: category.as_str(),
            cases,
        }
    }

    /// The gate as one test, so a report reader sees why the exit code is 1
    /// when no finding fails (an accepted High capping the grade, an
    /// incomplete check holding it at A, nothing graded).
    fn gate_suite(&self) -> Suite {
        let outcome = if self.passed {
            Outcome::Passed(None)
        } else {
            let reason = match (&self.overall, self.fail_under) {
                (None, _) => "ungraded: no category could be graded".to_string(),
                (Some(o), Some(threshold)) if o.letter < threshold => {
                    format!("grade {} is below {threshold}", o.letter)
                }
                (Some(_), _) => "a finding fails the gate".to_string(),
            };
            Outcome::Failed {
                kind: "gate",
                title: reason.clone(),
                detail: reason,
            }
        };
        Suite {
            name: "gate",
            cases: vec![Case {
                name: "grade".to_string(),
                outcome,
            }],
        }
    }
}

struct Suite {
    name: &'static str,
    cases: Vec<Case>,
}

impl Suite {
    fn failures(&self) -> usize {
        self.cases
            .iter()
            .filter(|c| matches!(c.outcome, Outcome::Failed { .. }))
            .count()
    }

    fn skipped(&self) -> usize {
        self.cases
            .iter()
            .filter(|c| matches!(c.outcome, Outcome::Skipped(_)))
            .count()
    }
}

struct Case {
    name: String,
    outcome: Outcome,
}

enum Outcome {
    /// Passed, with an optional note for `<system-out>`.
    Passed(Option<String>),
    Skipped(String),
    Failed {
        /// The `type` attribute: the severity, or `gate`.
        kind: &'static str,
        title: String,
        detail: String,
    },
}

impl Case {
    fn write(&self, out: &mut String, suite: &str) {
        let _ = write!(
            out,
            "    <testcase classname=\"seer.audit.{suite}\" name=\"{}\"",
            xml(&self.name)
        );
        match &self.outcome {
            Outcome::Passed(None) => out.push_str("/>\n"),
            Outcome::Passed(Some(note)) => {
                let _ = writeln!(
                    out,
                    ">\n      <system-out>{}</system-out>\n    </testcase>",
                    xml(note)
                );
            }
            Outcome::Skipped(reason) => {
                let _ = writeln!(
                    out,
                    ">\n      <skipped message=\"{}\"/>\n    </testcase>",
                    xml(reason)
                );
            }
            Outcome::Failed {
                kind,
                title,
                detail,
            } => {
                let _ = writeln!(
                    out,
                    ">\n      <failure message=\"{}\" type=\"{}\">{}</failure>\n    </testcase>",
                    xml(title),
                    kind,
                    xml(detail)
                );
            }
        }
    }
}

/// Escapes text for XML content and attribute values. Characters XML 1.0
/// cannot represent (controls other than tab, LF, CR) are dropped.
fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push_str("&#10;"),
            '\t' | '\r' => out.push(' '),
            c if c.is_control()
                || is_invisible_format(c)
                || matches!(c, '\u{FFFE}' | '\u{FFFF}') => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::baseline::{BaselineDiff, FindingKey};
    use crate::audit::checks::CheckOutput;

    fn report() -> AuditReport {
        let mut output = CheckOutput::default();
        output.ran(
            "email.dmarc",
            Category::Email,
            vec![
                Finding::new(
                    "email.dmarc.missing",
                    Category::Email,
                    Severity::High,
                    "example.com",
                    "No DMARC record",
                )
                .evidence("v=<spf1> & \"x\"\u{1b}[31m\nnext")
                .fix("Publish a DMARC record."),
                Finding::new(
                    "email.bimi.missing",
                    Category::Email,
                    Severity::Info,
                    "example.com",
                    "No BIMI record",
                ),
            ],
        );
        output.ran(
            "web.headers",
            Category::Web,
            vec![
                Finding::new(
                    "web.hsts.missing",
                    Category::Web,
                    Severity::Medium,
                    "example.com",
                    "No HSTS header",
                ),
                Finding::new(
                    "web.hsts.missing",
                    Category::Web,
                    Severity::Medium,
                    "www.example.com",
                    "No HSTS header",
                ),
            ],
        );
        output.incomplete("tls.cert", Category::Tls, "connect timed out");
        output.not_applicable("email.dane", Category::Email, "no MX");
        AuditReport::assemble("example.com".into(), "example.com".into(), output, None)
    }

    fn with_baseline(new: &[(&str, &str)]) -> AuditReport {
        let report = report();
        let new: Vec<FindingKey> = report
            .findings
            .iter()
            .filter(|f| new.contains(&(f.id, f.host.as_str())))
            .map(FindingKey::from)
            .collect();
        AuditReport {
            baseline: Some(BaselineDiff {
                recorded_at: "2026-01-01T00:00:00Z".parse().unwrap(),
                new,
                resolved: vec![],
                unchanged: 0,
                any_subject: 0,
                older_rules: 0,
            }),
            ..report
        }
    }

    #[test]
    fn sarif_has_one_rule_per_id_and_one_result_per_finding() {
        let sarif = report().to_sarif();
        assert_eq!(sarif["version"], "2.1.0");
        let run = &sarif["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let results = run["results"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(results.len(), 4);
        // Every result points at its rule, and names its host.
        for result in results {
            let index = result["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[index]["id"], result["ruleId"]);
            assert!(
                result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string()
            );
            assert!(result.get("baselineState").is_none());
        }
        let dmarc = &results[0];
        assert_eq!(dmarc["ruleId"], "email.dmarc.missing");
        assert_eq!(dmarc["level"], "error");
        // Control characters in evidence never reach the log.
        let text = dmarc["message"]["text"].as_str().unwrap();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert_eq!(rules[0]["help"]["text"], "Publish a DMARC record.");
        assert_eq!(rules[0]["properties"]["security-severity"], "8.0");
    }

    /// Regression: two findings with one id and host but different subjects
    /// shared a fingerprint, so code scanning merged them into one alert.
    #[test]
    fn sarif_fingerprints_tell_subjects_apart() {
        let finding = |subjects: &[&str]| {
            Finding::new(
                "dns.ns.dangling-domain",
                Category::Dns,
                Severity::Critical,
                "example.com",
                "t",
            )
            .subjects(subjects.iter().copied())
        };
        assert_eq!(
            fingerprint(&finding(&[])),
            "dns.ns.dangling-domain:example.com"
        );
        assert_eq!(
            fingerprint(&finding(&["b.net", "a.net"])),
            "dns.ns.dangling-domain:example.com:a.net,b.net"
        );
        assert_ne!(
            fingerprint(&finding(&["a.net"])),
            fingerprint(&finding(&["b.net"]))
        );
        // GitHub reads only `primaryLocationLineHash`, so it must tell them
        // apart too, and keep the `<hex>:<n>` form codeql-action leaves alone.
        let (a, b) = (
            line_hash(&finding(&["a.net"])),
            line_hash(&finding(&["b.net"])),
        );
        assert_ne!(a, b);
        assert_eq!(a, line_hash(&finding(&["a.net"])), "stable across runs");
        let (hex, n) = a.split_once(':').unwrap();
        assert_eq!((hex.len(), n), (16, "1"));
        assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    /// Regression: the SARIF left out properties GitHub code scanning
    /// documents as required: a rule's `fullDescription` and `help` (help only
    /// when the finding had a fix), a location's `region`, and the
    /// `primaryLocationLineHash` fingerprint, the only one it reads.
    #[test]
    fn sarif_has_what_github_code_scanning_requires() {
        let sarif = report().to_sarif();
        let run = &sarif["runs"][0];
        for rule in run["tool"]["driver"]["rules"].as_array().unwrap() {
            for text in ["shortDescription", "fullDescription", "help"] {
                assert!(
                    !rule[text]["text"].as_str().unwrap_or("").is_empty(),
                    "{text} in {rule}"
                );
            }
        }
        for result in run["results"].as_array().unwrap() {
            let location = &result["locations"][0]["physicalLocation"];
            for key in ["startLine", "startColumn", "endLine", "endColumn"] {
                assert_eq!(location["region"][key], 1, "{key}");
            }
            assert!(result["partialFingerprints"]["primaryLocationLineHash"].is_string());
        }
    }

    #[test]
    fn sarif_marks_baseline_state() {
        let sarif = with_baseline(&[("web.hsts.missing", "www.example.com")]).to_sarif();
        let states: Vec<(&str, &str)> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["locations"][0]["logicalLocations"][0]["name"]
                        .as_str()
                        .unwrap(),
                    r["baselineState"].as_str().unwrap(),
                )
            })
            .collect();
        assert!(states.contains(&("www.example.com", "new")));
        assert_eq!(states.iter().filter(|s| s.1 == "unchanged").count(), 3);
    }

    #[test]
    fn junit_counts_failures_and_skips_and_escapes_remote_text() {
        let xml = report().to_junit();
        // 4 checks + 4 findings + the gate; High + 2×Medium fail, Info and
        // the gate pass; the incomplete and the not-applicable check are
        // skipped.
        assert!(
            xml.contains("<testsuites name=\"seer audit example.com\" tests=\"9\" failures=\"3\" skipped=\"2\">"),
            "{xml}"
        );
        assert!(xml.contains("<testsuite name=\"email\" tests=\"4\" failures=\"1\" skipped=\"1\">"));
        assert!(xml.contains("<skipped message=\"incomplete: connect timed out\"/>"));
        assert!(xml.contains("<failure message=\"No DMARC record\" type=\"high\">"));
        // Markup and escapes in evidence are neutralised.
        assert!(xml.contains("v=&lt;spf1&gt; &amp; &quot;x&quot;"), "{xml}");
        assert!(!xml.contains('\u{1b}'));
        // Every category has a suite, graded or not, and the gate one more.
        assert_eq!(xml.matches("<testsuite ").count(), Category::ALL.len() + 1);
        assert!(xml.contains("<testcase classname=\"seer.audit.gate\" name=\"grade\"/>"));
    }

    /// Regression: the gate could fail (a grade below `--fail-under`, an
    /// ungraded audit) while the JUnit file reported no failure at all.
    #[test]
    fn junit_fails_the_gate_test_when_the_gate_fails() {
        let mut output = CheckOutput::default();
        output.ran("email.dmarc", Category::Email, vec![]);
        output.incomplete("tls.cert", Category::Tls, "connect timed out");
        let report = AuditReport::assemble(
            "example.com".into(),
            "example.com".into(),
            output,
            Some(crate::grade::Letter::APlus),
        );
        assert!(!report.passed);
        let xml = report.to_junit();
        assert!(xml.contains("tests=\"3\" failures=\"1\""), "{xml}");
        assert!(
            xml.contains("<failure message=\"grade A is below A+\" type=\"gate\">"),
            "{xml}"
        );

        let mut output = CheckOutput::default();
        output.incomplete("tls.cert", Category::Tls, "offline");
        let xml = AuditReport::assemble("h".into(), "h".into(), output, None).to_junit();
        assert!(
            xml.contains("message=\"ungraded: no category could be graded\""),
            "{xml}"
        );
    }

    /// Regression: two findings with one id and host but different subjects
    /// (two mail hosts without STARTTLS) gave two same-named test cases.
    #[test]
    fn junit_names_tell_subjects_apart() {
        let mut output = CheckOutput::default();
        let finding = |mx: &str| {
            Finding::new(
                "email.smtp.no-starttls",
                Category::Email,
                Severity::High,
                "example.com",
                "t",
            )
            .subjects([mx])
        };
        output.ran(
            "email.smtp",
            Category::Email,
            vec![finding("mx2.example.net"), finding("mx1.example.net")],
        );
        let xml = AuditReport::assemble("example.com".into(), "example.com".into(), output, None)
            .to_junit();
        assert!(
            xml.contains("name=\"email.smtp.no-starttls [example.com] mx1.example.net\""),
            "{xml}"
        );
        assert!(
            xml.contains("name=\"email.smtp.no-starttls [example.com] mx2.example.net\""),
            "{xml}"
        );
    }

    /// Regression: bidi overrides and zero-width characters in remote
    /// evidence reached SARIF and JUnit, reordering what a reviewer reads.
    #[test]
    fn invisible_format_characters_never_reach_either_format() {
        let mut output = CheckOutput::default();
        output.ran(
            "web.headers",
            Category::Web,
            vec![Finding::new(
                "web.disclosure.banner",
                Category::Web,
                Severity::Low,
                "example.com",
                "t",
            )
            .evidence("server: nginx/1.2\u{202E}detcader\u{200B}\u{2028}x")],
        );
        let report =
            AuditReport::assemble("example.com".into(), "example.com".into(), output, None);
        let sarif = report.to_sarif().to_string();
        let xml = report.to_junit();
        for text in [&sarif, &xml] {
            assert!(
                !text.contains(['\u{202E}', '\u{200B}', '\u{2028}']),
                "{text}"
            );
        }
        assert!(xml.contains("nginx/1.2detcader x"), "{xml}");
        assert_eq!(super::xml("a\u{2066}b"), "ab");
    }

    #[test]
    fn junit_passes_findings_the_baseline_accepts() {
        let xml = with_baseline(&[("web.hsts.missing", "www.example.com")]).to_junit();
        assert!(xml.contains("failures=\"1\" skipped=\"2\">"), "{xml}");
        assert!(xml.contains("accepted by the baseline"));
    }

    #[test]
    fn xml_escape_drops_what_xml_cannot_carry() {
        assert_eq!(
            xml("a\u{0}b\u{8}c\td\ne<&>'\""),
            "abc d&#10;e&lt;&amp;&gt;&apos;&quot;"
        );
    }
}
