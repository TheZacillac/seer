//! Audit baselines: accept today's findings, fail only on new ones.
//!
//! A domain with long-standing findings cannot pass a grade gate until all
//! of them are fixed, which makes the gate useless as a regression check.
//! A baseline is the set of findings that were present when it was
//! recorded, keyed by finding id and host — the stable contract of
//! [`Finding`]. [`AuditReport::with_baseline`] diffs a fresh
//! report against it and changes the gate: accepted findings no longer fail
//! it, whatever their severity, and any new finding above Info does.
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

/// What identifies a finding across runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FindingKey {
    /// The finding id (`<category>.<check>.<condition>`).
    pub id: String,
    /// The host the finding is about.
    pub host: String,
}

impl From<&Finding> for FindingKey {
    fn from(f: &Finding) -> Self {
        Self {
            id: f.id.to_string(),
            host: f.host.clone(),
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
    /// Accepted findings, sorted, so the file diffs cleanly.
    pub findings: BTreeSet<FindingKey>,
}

/// A report compared with a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaselineDiff {
    /// When the baseline was recorded.
    pub recorded_at: Timestamp,
    /// Findings in the report that the baseline does not accept.
    pub new: Vec<FindingKey>,
    /// Accepted findings the report no longer has. A check that did not
    /// finish cannot report its findings, so with an incomplete audit
    /// ([`AuditReport::complete`]) this may list ones that are still there.
    pub resolved: Vec<FindingKey>,
    /// Findings both have.
    pub unchanged: usize,
}

impl AuditBaseline {
    /// The baseline accepting every finding in `report`.
    pub fn of(report: &AuditReport) -> Self {
        Self {
            version: VERSION,
            domain: report.domain.clone(),
            recorded_at: Timestamp::now(),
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

    fn diff(&self, report: &AuditReport) -> BaselineDiff {
        let current: BTreeSet<FindingKey> = report.findings.iter().map(FindingKey::from).collect();
        BaselineDiff {
            recorded_at: self.recorded_at,
            new: current.difference(&self.findings).cloned().collect(),
            resolved: self.findings.difference(&current).cloned().collect(),
            unchanged: current.intersection(&self.findings).count(),
        }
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
        let regressed = self.findings.iter().any(|f| {
            f.severity > Severity::Info && diff.new.iter().any(|k| k.id == f.id && k.host == f.host)
        });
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

    fn key(id: &str) -> FindingKey {
        FindingKey {
            id: id.into(),
            host: "example.com".into(),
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
        assert_eq!(diff.new, vec![key("web.b.y")]);
        assert_eq!(diff.resolved, vec![key("web.a.x")]);

        // A new Info finding is listed and does not fail.
        let info = report(&[("web.c.z", Severity::Info)], None)
            .with_baseline(&baseline)
            .unwrap();
        assert!(info.passed);
        assert_eq!(info.baseline.unwrap().new, vec![key("web.c.z")]);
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
