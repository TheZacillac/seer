//! Audit baselines: accept today's findings, fail only on new ones.
//!
//! A domain with long-standing findings cannot pass a grade gate until all
//! of them are fixed, which makes the gate useless as a regression check.
//! A baseline is the set of findings that were present when it was
//! recorded, keyed by finding id and host — the stable contract of
//! [`Finding`]. [`AuditReport::with_baseline`] diffs a fresh
//! report against it and changes the gate: accepted findings no longer fail
//! it, at the severity they were accepted with or below, and any new
//! finding above Info does. An accepted finding counts as new again when it
//! becomes more severe or names one more subject (a mail host, DKIM
//! selector, port, cookie, URL… — a [`Finding`]'s `subjects`).
//!
//! The baseline is a small JSON file the caller names (kept beside the code
//! it gates, so CI sees it), not a `~/.seer` store. [`AuditBaseline::load`]
//! and [`AuditBaseline::save`] are blocking file I/O: call them from
//! `spawn_blocking` in async code.

use std::collections::BTreeSet;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::{AuditReport, Finding, Severity};
use crate::error::{Result, SeerError};

/// The file format version [`AuditBaseline::save`] writes.
const VERSION: u32 = 1;

const DNSSEC_BROKEN: &str = "dns.dnssec.broken";
const DNSSEC_EXPIRED: &str = "dns.dnssec.signature-expired";
const DMARC_PARTIAL: &str = "email.dmarc.partial";
const DMARC_NONE: &str = "email.dmarc.policy-none";

/// What identifies a finding across runs.
///
/// A baseline written before severities and subjects were recorded has
/// neither, and accepts its findings at any severity and for any subject.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FindingKey {
    /// The finding id (`<category>.<check>.<condition>`).
    pub id: String,
    /// The host the finding is about.
    pub host: String,
    /// How severe it was: a finding that has since become more severe is new.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// The parts of the host that had it (the finding's `subjects`): one more
    /// affected mail host is new.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub subjects: BTreeSet<String>,
}

impl FindingKey {
    /// True when this baseline entry is about the finding `key`.
    ///
    /// An accepted `dns.dnssec.broken` also covers
    /// `dns.dnssec.signature-expired`: up to 0.70 a zone with a lapsed
    /// signature was reported as broken, and to validators it is both.
    fn covers(&self, key: &Self) -> bool {
        self.host == key.host
            && (self.id == key.id || (self.id == DNSSEC_BROKEN && key.id == DNSSEC_EXPIRED))
    }

    /// True when the entry was accepted at `key`'s severity or a worse one.
    /// `dns.dnssec.signature-expired` was High up to 0.70 and is Critical
    /// now: the scale moved, not the zone.
    fn as_severe_as(&self, key: &Self) -> bool {
        self.id == DNSSEC_EXPIRED || self.severity.is_none_or(|s| Some(s) >= key.severity)
    }
}

impl From<&Finding> for FindingKey {
    fn from(f: &Finding) -> Self {
        Self {
            id: f.id.to_string(),
            host: f.host.clone(),
            severity: Some(f.severity),
            subjects: f.subjects.iter().cloned().collect(),
        }
    }
}

/// The findings accepted for one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditBaseline {
    pub version: u32,
    /// The audited domain (normalized).
    pub domain: String,
    pub recorded_at: Timestamp,
    /// The seer version that recorded it. A file without one was recorded
    /// by 0.70 or earlier, and accepts what that seer could not report
    /// (counted in [`BaselineDiff::older_rules`]) until it is recorded again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by: Option<String>,
    /// Accepted findings, sorted, so the file diffs cleanly.
    pub findings: BTreeSet<FindingKey>,
}

/// A report compared with a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaselineDiff {
    /// When the baseline was recorded.
    pub recorded_at: Timestamp,
    /// Findings in the report that the baseline does not accept: absent from
    /// it, now more severe, or affecting a subject it does not name.
    pub new: Vec<FindingKey>,
    /// Accepted findings the report no longer has. A check that did not
    /// finish cannot report its findings, so with an incomplete audit
    /// ([`AuditReport::complete`]) this may list ones that are still there.
    pub resolved: Vec<FindingKey>,
    /// Findings both have.
    pub unchanged: usize,
    /// How many of the unchanged findings name their subjects (ports, CVEs,
    /// hosts) while the baseline entry accepting them does not: recorded
    /// before seer kept them, it accepts any subject until recorded again.
    #[serde(skip_serializing_if = "is_zero")]
    pub any_subject: usize,
    /// How many of the unchanged findings pass only because the baseline was
    /// recorded by seer 0.70 or earlier, which could not report them: a DMARC
    /// `quarantine; pct=0` policy it accepted as partial enforcement, and the
    /// registration findings of a host below its registrable domain.
    #[serde(skip_serializing_if = "is_zero")]
    pub older_rules: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl AuditBaseline {
    /// The baseline accepting every finding in `report`.
    pub fn of(report: &AuditReport) -> Self {
        Self {
            version: VERSION,
            domain: report.domain.clone(),
            recorded_at: Timestamp::now(),
            recorded_by: Some(env!("CARGO_PKG_VERSION").to_string()),
            findings: report.findings.iter().map(FindingKey::from).collect(),
        }
    }

    /// Reads a baseline file. Blocking.
    pub fn load(path: &Path) -> Result<Self> {
        let invalid = |why: String| {
            SeerError::InvalidInput(format!("audit baseline {}: {why}", path.display()))
        };
        let text = std::fs::read_to_string(path).map_err(|e| invalid(e.to_string()))?;
        let baseline: Self = serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        if baseline.version != VERSION {
            return Err(invalid(format!(
                "version {} is not supported (expected {VERSION})",
                baseline.version
            )));
        }
        Ok(baseline)
    }

    /// Writes the baseline as pretty JSON with a trailing newline. Blocking.
    pub fn save(&self, path: &Path) -> Result<()> {
        let failed = |why: String| {
            SeerError::InvalidInput(format!("audit baseline {}: {why}", path.display()))
        };
        let mut text = serde_json::to_string_pretty(self).map_err(|e| failed(e.to_string()))?;
        text.push('\n');
        std::fs::write(path, text).map_err(|e| failed(e.to_string()))
    }

    /// True when the baseline accepts `key`: an entry for the same finding,
    /// at least as severe, covers it. A subject counts as covered when any
    /// entry names it; an entry without subjects covers them all. An accepted
    /// broken chain also accepts every other DNSSEC finding on that host: a
    /// later seer can read more of a broken zone than the one that recorded it.
    fn accepts(&self, key: &FindingKey) -> bool {
        self.accepts_now(key) || self.older_rules(key)
    }

    fn accepts_now(&self, key: &FindingKey) -> bool {
        let entries: Vec<&FindingKey> = self
            .findings
            .iter()
            .filter(|e| {
                let hidden_by_break = e.id == DNSSEC_BROKEN
                    && e.host == key.host
                    && key.id.starts_with("dns.dnssec.");
                (e.covers(key) || hidden_by_break) && e.as_severe_as(key)
            })
            .collect();
        !entries.is_empty()
            && (entries.iter().any(|e| e.subjects.is_empty())
                || key
                    .subjects
                    .iter()
                    .all(|s| entries.iter().any(|e| e.subjects.contains(s))))
    }

    /// True when a baseline recorded by seer 0.70 or earlier accepts `key`
    /// because that seer could not report it. `quarantine; pct=0` was
    /// `email.dmarc.partial` (Low) and is `email.dmarc.policy-none` (Medium),
    /// and a host below its registrable domain had no registration check.
    /// Recording the baseline again ends both.
    fn older_rules(&self, key: &FindingKey) -> bool {
        self.recorded_by.is_none()
            && ((key.id.starts_with("registration.") && key.host != self.domain)
                || (key.id == DMARC_NONE && self.accepted_partial(&key.host)))
    }

    fn accepted_partial(&self, host: &str) -> bool {
        self.findings
            .iter()
            .any(|e| e.id == DMARC_PARTIAL && e.host == host)
    }

    fn diff(&self, report: &AuditReport) -> BaselineDiff {
        let current: BTreeSet<FindingKey> = report.findings.iter().map(FindingKey::from).collect();
        let (unchanged, new): (Vec<_>, Vec<_>) =
            current.iter().cloned().partition(|key| self.accepts(key));
        let still_there = |entry: &FindingKey| {
            current.iter().any(|key| {
                (entry.id == DMARC_PARTIAL
                    && key.id == DMARC_NONE
                    && key.host == entry.host
                    && self.recorded_by.is_none())
                    || entry.covers(key)
                        && (entry.subjects.is_empty()
                            || key.subjects.is_empty()
                            || !entry.subjects.is_disjoint(&key.subjects))
            })
        };
        let any_subject = unchanged
            .iter()
            .filter(|key| !key.subjects.is_empty())
            .filter(|key| {
                self.findings
                    .iter()
                    .any(|e| e.id == key.id && e.host == key.host && e.subjects.is_empty())
            })
            .count();
        let older_rules = unchanged
            .iter()
            .filter(|key| !self.accepts_now(key))
            .count();
        BaselineDiff {
            recorded_at: self.recorded_at,
            new,
            resolved: self
                .findings
                .iter()
                .filter(|entry| !still_there(entry))
                .cloned()
                .collect(),
            unchanged: unchanged.len(),
            any_subject,
            older_rules,
        }
    }
}

impl BaselineDiff {
    /// True when `finding` is one the baseline does not accept.
    pub fn is_new(&self, finding: &Finding) -> bool {
        self.new.contains(&FindingKey::from(finding))
    }
}

impl AuditReport {
    /// Compares the report with `baseline` and re-computes the gate
    /// ([`AuditReport::passed`]): graded, no new finding above Info, and at
    /// least `fail_under` when one was set. An accepted finding does not
    /// fail the gate, Critical included — accepting it is what the baseline
    /// records. Errors when the baseline is for another domain.
    pub fn with_baseline(mut self, baseline: &AuditBaseline) -> Result<Self> {
        if baseline.domain != self.domain {
            return Err(SeerError::InvalidInput(format!(
                "the audit baseline is for {}, not {}",
                baseline.domain, self.domain
            )));
        }
        let diff = baseline.diff(&self);
        let regressed = self
            .findings
            .iter()
            .any(|f| f.severity > Severity::Info && diff.is_new(f));
        self.passed = match &self.overall {
            None => false,
            Some(overall) => {
                !regressed
                    && self
                        .fail_under
                        .is_none_or(|threshold| overall.letter >= threshold)
            }
        };
        self.baseline = Some(diff);
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::checks::CheckOutput;
    use crate::audit::Category;
    use crate::grade::Letter;

    fn report(findings: &[(&'static str, Severity)], fail_under: Option<Letter>) -> AuditReport {
        let mut output = CheckOutput::default();
        output.ran(
            "web.headers",
            Category::Web,
            findings
                .iter()
                .map(|&(id, severity)| {
                    Finding::new(id, Category::Web, severity, "example.com", "t")
                })
                .collect(),
        );
        AuditReport::assemble(
            "example.com".into(),
            "example.com".into(),
            output,
            fail_under,
        )
    }

    fn key(id: &str, severity: Severity) -> FindingKey {
        FindingKey {
            id: id.into(),
            host: "example.com".into(),
            severity: Some(severity),
            ..FindingKey::default()
        }
    }

    #[test]
    fn accepted_findings_pass_and_new_ones_fail() {
        let before = report(&[("web.a.x", Severity::Critical)], None);
        assert!(!before.passed, "a Critical finding fails the plain gate");
        let baseline = AuditBaseline::of(&before);

        // Unchanged: the accepted Critical no longer fails the gate.
        let same = before.clone().with_baseline(&baseline).unwrap();
        assert!(same.passed);
        let diff = same.baseline.unwrap();
        assert!(diff.new.is_empty() && diff.resolved.is_empty());
        assert_eq!(diff.unchanged, 1);

        // A new Low finding fails it; the fixed one is listed as resolved.
        let after = report(&[("web.b.y", Severity::Low)], None)
            .with_baseline(&baseline)
            .unwrap();
        assert!(!after.passed);
        let diff = after.baseline.unwrap();
        assert_eq!(diff.new, vec![key("web.b.y", Severity::Low)]);
        assert_eq!(diff.resolved, vec![key("web.a.x", Severity::Critical)]);

        // A new Info finding is listed and does not fail.
        let info = report(&[("web.c.z", Severity::Info)], None)
            .with_baseline(&baseline)
            .unwrap();
        assert!(info.passed);
        assert_eq!(
            info.baseline.unwrap().new,
            vec![key("web.c.z", Severity::Info)]
        );
    }

    /// Regression: a finding accepted as Low stayed accepted when it became
    /// High, and one accepted for a mail host covered every other host.
    #[test]
    fn a_worse_or_wider_finding_is_new_again() {
        let mx = |severity, hosts: &[&str]| {
            let mut output = CheckOutput::default();
            output.ran(
                "email.smtp",
                Category::Email,
                hosts
                    .iter()
                    .map(|h| {
                        Finding::new(
                            "email.smtp.x",
                            Category::Email,
                            severity,
                            "example.com",
                            "t",
                        )
                        .subjects([*h])
                    })
                    .collect(),
            );
            AuditReport::assemble("example.com".into(), "example.com".into(), output, None)
        };
        let baseline = AuditBaseline::of(&mx(Severity::Medium, &["mx1", "mx2"]));
        let gate = |report: AuditReport| {
            let report = report.with_baseline(&baseline).unwrap();
            let diff = report.baseline.clone().unwrap();
            (report.passed, diff.new.len(), diff.resolved.len())
        };
        assert_eq!(gate(mx(Severity::Medium, &["mx1", "mx2"])), (true, 0, 0));
        assert_eq!(gate(mx(Severity::Low, &["mx1", "mx2"])), (true, 0, 0));
        assert_eq!(gate(mx(Severity::Medium, &["mx1"])), (true, 0, 1));
        assert_eq!(gate(mx(Severity::High, &["mx1", "mx2"])), (false, 2, 0));
        assert_eq!(gate(mx(Severity::Medium, &["mx1", "mx3"])), (false, 1, 1));

        // A file written before either was recorded accepts both.
        let mut old = baseline.clone();
        old.findings = std::iter::once(FindingKey {
            id: "email.smtp.x".into(),
            host: "example.com".into(),
            ..FindingKey::default()
        })
        .collect();
        let report = mx(Severity::High, &["mx3"]).with_baseline(&old).unwrap();
        assert!(report.passed);
        // ... and the report says so, until it is recorded again.
        assert_eq!(report.baseline.unwrap().any_subject, 1);
        let same = mx(Severity::Medium, &["mx1"]).with_baseline(&baseline);
        assert_eq!(same.unwrap().baseline.unwrap().any_subject, 0);
    }

    /// Upgrading seer must not fail a gate whose zone did not change: 0.70
    /// recorded a lapsed DNSSEC signature as High, or as a broken chain.
    #[test]
    fn a_lapsed_signature_accepted_by_an_older_seer_stays_accepted() {
        let now = report(&[(DNSSEC_EXPIRED, Severity::Critical)], None);
        for (id, severity) in [
            (DNSSEC_EXPIRED, Severity::High),
            (DNSSEC_BROKEN, Severity::Critical),
        ] {
            let old = AuditBaseline::of(&report(&[(id, severity)], None));
            let compared = now.clone().with_baseline(&old).unwrap();
            assert!(compared.passed, "{id}");
            let diff = compared.baseline.unwrap();
            assert_eq!((diff.new.len(), diff.resolved.len()), (0, 0), "{id}");
        }
        // Regression: hygiene findings an older seer could not read on a
        // broken zone are not news, but fixing the chain still shows.
        let old = AuditBaseline::of(&report(&[(DNSSEC_BROKEN, Severity::Critical)], None));
        let walkable = ("dns.dnssec.zone-walkable", Severity::Low);
        let more = report(&[(DNSSEC_BROKEN, Severity::Critical), walkable], None);
        assert!(more.with_baseline(&old).unwrap().passed);
        let repaired = report(&[walkable], None).with_baseline(&old).unwrap();
        assert_eq!(repaired.baseline.unwrap().resolved.len(), 1);
        // Not the other way round: a broken DS is worse news than a lapse.
        let old = AuditBaseline::of(&now);
        let broken = report(&[(DNSSEC_BROKEN, Severity::Critical)], None);
        assert!(!broken.with_baseline(&old).unwrap().passed);
    }

    /// Regression: upgrading past 0.70 failed a gate whose domain had not
    /// changed, in two cases that seer could not report: `quarantine; pct=0`
    /// (then accepted as partial) and a subdomain's registration (then not
    /// checked). A baseline 0.70 recorded accepts both, says so, and stops
    /// once recorded again.
    #[test]
    fn what_an_older_seer_could_not_report_stays_accepted_until_recorded_again() {
        let audit = |domain: &str, findings: Vec<Finding>| {
            let mut output = CheckOutput::default();
            output.ran("x", Category::Email, findings);
            AuditReport::assemble(domain.into(), domain.into(), output, None)
        };
        let finding = |id: &'static str, severity, host: &str| {
            Finding::new(id, Category::Email, severity, host, "t")
        };
        let older = |report: &AuditReport| AuditBaseline {
            recorded_by: None,
            ..AuditBaseline::of(report)
        };

        let partial = audit(
            "example.com",
            vec![finding(DMARC_PARTIAL, Severity::Low, "example.com")],
        );
        let none = audit(
            "example.com",
            vec![finding(DMARC_NONE, Severity::Medium, "example.com")],
        );
        let compared = none.clone().with_baseline(&older(&partial)).unwrap();
        assert!(compared.passed);
        let diff = compared.baseline.unwrap();
        assert_eq!(
            (diff.new.len(), diff.resolved.len(), diff.older_rules),
            (0, 0, 1)
        );
        assert!(
            !none
                .clone()
                .with_baseline(&AuditBaseline::of(&partial))
                .unwrap()
                .passed
        );

        let host = "www.example.com";
        let expiring = finding("registration.expiry.soon", Severity::High, "example.com");
        let before = audit(host, vec![]);
        let after = audit(host, vec![expiring.clone()]);
        let compared = after.clone().with_baseline(&older(&before)).unwrap();
        assert!(compared.passed);
        assert_eq!(compared.baseline.unwrap().older_rules, 1);
        assert!(
            !after
                .clone()
                .with_baseline(&AuditBaseline::of(&before))
                .unwrap()
                .passed
        );
        // The registrable domain itself always had the check.
        let apex = audit("example.com", vec![expiring]);
        assert!(
            !apex
                .with_baseline(&older(&audit("example.com", vec![])))
                .unwrap()
                .passed
        );
    }

    #[test]
    fn fail_under_and_grading_still_apply() {
        let high = [("web.a.x", Severity::High)];
        let baseline = AuditBaseline::of(&report(&high, None));
        // No regression, but the grade (capped at C by the High) is below A.
        let gated = report(&high, Some(Letter::A))
            .with_baseline(&baseline)
            .unwrap();
        assert!(!gated.passed);

        // Nothing graded never passes, baseline or not.
        let mut output = CheckOutput::default();
        output.incomplete("x", Category::Web, "offline");
        let offline =
            AuditReport::assemble("example.com".into(), "example.com".into(), output, None);
        let empty = AuditBaseline::of(&report(&[], None));
        assert!(!offline.with_baseline(&empty).unwrap().passed);
    }

    #[test]
    fn a_baseline_for_another_domain_is_refused() {
        let mut baseline = AuditBaseline::of(&report(&[], None));
        baseline.domain = "other.test".into();
        assert!(report(&[], None).with_baseline(&baseline).is_err());
    }

    #[test]
    fn the_file_round_trips_and_bad_files_are_errors() {
        let dir =
            std::env::temp_dir().join(format!("seer-audit-baseline-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.json");
        let baseline = AuditBaseline::of(&report(&[("web.a.x", Severity::Low)], None));
        baseline.save(&path).unwrap();
        assert_eq!(AuditBaseline::load(&path).unwrap(), baseline);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("}\n") && text.contains("\"web.a.x\""));

        assert!(AuditBaseline::load(&dir.join("missing.json")).is_err());
        std::fs::write(&path, "not json").unwrap();
        assert!(AuditBaseline::load(&path).is_err());
        std::fs::write(&path, text.replace("\"version\": 1", "\"version\": 9")).unwrap();
        let err = AuditBaseline::load(&path).unwrap_err().to_string();
        assert!(err.contains("version 9"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
