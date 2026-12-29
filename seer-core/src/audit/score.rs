//! Turns check runs and findings into category grades and an overall grade.
//!
//! Each category starts at 100 and loses [`Severity::deduction`] points per
//! finding (floor 0), its Low findings together at most [`LOW_CAP`] — a
//! pile of hardening nits cannot outweigh one real problem. A category with at least one check that ran is graded;
//! one whose checks were all incomplete is ungraded (`?`) and drops out of
//! the overall weighted mean, whose weights are renormalised; the mean is
//! rounded to the nearest point. Each category also says how many of its
//! applicable checks ran, so a grade read off one check of nine says so.
//! Caps apply after the mean: any Critical caps the letter at F, any High
//! at C, any Medium at A (each the plain letter: a High holds a C+ at C)
//! — a takeover or an expired certificate cannot hide
//! behind good scores, and A+ means nothing worse than Low was found. An
//! audit with an incomplete check is held at A too: A+ is never given for
//! what was not checked.

use serde::Serialize;

use super::finding::{Category, CheckRun, CheckStatus, Finding, Severity};
use crate::grade::Letter;

/// How a category came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CategoryState {
    Graded,
    /// Every check in the category was incomplete.
    Incomplete,
    /// No check applied.
    NotApplicable,
}

/// One category's grade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CategoryGrade {
    pub category: Category,
    pub state: CategoryState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub letter: Option<Letter>,
    /// Checks in the category that ran.
    pub checks_ran: u32,
    /// Checks in the category that applied (ran or incomplete; a
    /// not-applicable check counts in neither).
    pub checks_total: u32,
}

/// The overall grade after caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverallGrade {
    /// Weighted mean of the graded categories (caps do not change it).
    pub score: u32,
    pub letter: Letter,
    /// The severity whose cap lowered the letter, if one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capped_by: Option<Severity>,
    /// True when an incomplete check held the letter at A.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub capped_incomplete: bool,
}

/// The most a category's Low findings together can take off: one Medium's
/// worth.
pub const LOW_CAP: u32 = 10;

/// The letter an incomplete audit is held at.
const INCOMPLETE_CEILING: Letter = Letter::A;

/// Grades every category in [`Category::ALL`] order.
pub(crate) fn grade_categories(runs: &[CheckRun], findings: &[Finding]) -> Vec<CategoryGrade> {
    Category::ALL
        .iter()
        .map(|&category| {
            let mut statuses = runs
                .iter()
                .filter(|r| r.category == category)
                .map(|r| &r.status);
            let state = if statuses.clone().any(|s| *s == CheckStatus::Ran) {
                CategoryState::Graded
            } else if statuses.any(|s| matches!(s, CheckStatus::Incomplete { .. })) {
                CategoryState::Incomplete
            } else {
                CategoryState::NotApplicable
            };
            let score = (state == CategoryState::Graded).then(|| {
                let (low, rest): (Vec<&Finding>, Vec<&Finding>) = findings
                    .iter()
                    .filter(|f| f.category == category)
                    .partition(|f| f.severity == Severity::Low);
                let lost: u32 = rest.iter().map(|f| f.severity.deduction()).sum::<u32>()
                    + low
                        .iter()
                        .map(|f| f.severity.deduction())
                        .sum::<u32>()
                        .min(LOW_CAP);
                100u32.saturating_sub(lost)
            });
            let in_category = || runs.iter().filter(|r| r.category == category);
            let count = |pred: fn(&CheckStatus) -> bool| {
                u32::try_from(in_category().filter(|r| pred(&r.status)).count()).unwrap_or(u32::MAX)
            };
            CategoryGrade {
                category,
                state,
                score,
                letter: score.map(Letter::from_score),
                checks_ran: count(|s| *s == CheckStatus::Ran),
                checks_total: count(|s| !matches!(s, CheckStatus::NotApplicable { .. })),
            }
        })
        .collect()
}

/// The overall grade, or `None` when no category was graded. `complete` is
/// false when any check was incomplete.
pub(crate) fn overall(
    grades: &[CategoryGrade],
    findings: &[Finding],
    complete: bool,
) -> Option<OverallGrade> {
    let graded: Vec<(u32, u32)> = grades
        .iter()
        .filter_map(|g| g.score.map(|s| (s, g.category.weight())))
        .collect();
    let total_weight: u32 = graded.iter().map(|(_, w)| w).sum();
    if total_weight == 0 {
        return None;
    }
    let weighted: u32 = graded.iter().map(|(s, w)| s * w).sum();
    let score = (weighted + total_weight / 2) / total_weight;
    let uncapped = Letter::from_score(score);
    let worst = findings.iter().map(|f| f.severity).max();
    let ceiling = match worst {
        Some(Severity::Critical) => Some((Severity::Critical, Letter::F)),
        Some(Severity::High) => Some((Severity::High, Letter::C)),
        Some(Severity::Medium) => Some((Severity::Medium, Letter::A)),
        _ => None,
    };
    let capped_by =
        ceiling.and_then(|(severity, ceiling)| (uncapped > ceiling).then_some(severity));
    let capped_incomplete = !complete && uncapped > INCOMPLETE_CEILING;
    let letter = [
        Some(uncapped),
        ceiling.map(|(_, l)| l),
        (!complete).then_some(INCOMPLETE_CEILING),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(uncapped);
    Some(OverallGrade {
        score,
        letter,
        capped_by,
        capped_incomplete,
    })
}

/// How many fixes `AuditReport::top_fixes` lists, at most.
pub const TOP_FIXES: usize = 5;

/// What fixing one finding is worth: the overall score and letter the
/// audit would get without it, everything else unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScoreGain {
    pub id: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub host: String,
    pub title: String,
    /// Points the overall score would gain.
    pub points: u32,
    /// The overall letter after the fix.
    pub letter: Letter,
}

/// The fixes worth most, best first: a higher letter after the fix, then
/// more points, then the findings' own order. At most [`TOP_FIXES`]; a fix
/// that changes neither score nor letter is left out.
pub(crate) fn top_fixes(
    runs: &[CheckRun],
    findings: &[Finding],
    complete: bool,
    current: &OverallGrade,
) -> Vec<ScoreGain> {
    let mut gains: Vec<ScoreGain> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.severity > Severity::Info)
        .filter_map(|(i, f)| {
            let rest: Vec<Finding> = findings
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, f)| f.clone())
                .collect();
            let after = overall(&grade_categories(runs, &rest), &rest, complete)?;
            let points = after.score.saturating_sub(current.score);
            (points > 0 || after.letter > current.letter).then(|| ScoreGain {
                id: f.id,
                category: f.category,
                severity: f.severity,
                host: f.host.clone(),
                title: f.title.clone(),
                points,
                letter: after.letter,
            })
        })
        .collect();
    // Stable: equal gains keep the findings' (severity-first) order.
    gains.sort_by(|a, b| b.letter.cmp(&a.letter).then(b.points.cmp(&a.points)));
    gains.truncate(TOP_FIXES);
    gains
}

/// The pass gate: a grade exists, nothing is Critical, and the letter meets
/// `fail_under` when one is set. An ungraded (e.g. offline) audit never passes.
pub(crate) fn passed(
    overall: Option<&OverallGrade>,
    findings: &[Finding],
    fail_under: Option<Letter>,
) -> bool {
    let Some(overall) = overall else {
        return false;
    };
    !findings.iter().any(|f| f.severity == Severity::Critical)
        && fail_under.is_none_or(|threshold| overall.letter >= threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::{Category, CheckRun, CheckStatus, Finding, Severity};

    fn ran(check: &'static str, category: Category) -> CheckRun {
        CheckRun {
            check,
            category,
            status: CheckStatus::Ran,
        }
    }
    fn incomplete(check: &'static str, category: Category) -> CheckRun {
        CheckRun {
            check,
            category,
            status: CheckStatus::Incomplete {
                reason: "timeout".into(),
            },
        }
    }
    fn na(check: &'static str, category: Category) -> CheckRun {
        CheckRun {
            check,
            category,
            status: CheckStatus::NotApplicable {
                reason: "n/a".into(),
            },
        }
    }
    fn finding(category: Category, severity: Severity) -> Finding {
        Finding::new("web.test.thing", category, severity, "example.com", "t")
    }
    fn grade_of(grades: &[CategoryGrade], c: Category) -> &CategoryGrade {
        grades.iter().find(|g| g.category == c).unwrap()
    }
    fn all_ran() -> Vec<CheckRun> {
        Category::ALL.iter().map(|&c| ran("x", c)).collect()
    }

    #[test]
    fn deductions_accumulate_and_floor_at_zero() {
        let findings = vec![
            finding(Category::Web, Severity::Medium),
            finding(Category::Web, Severity::Low),
        ];
        let grades = grade_categories(&all_ran(), &findings);
        assert_eq!(grade_of(&grades, Category::Web).score, Some(87));
        assert_eq!(grade_of(&grades, Category::Web).letter, Some(Letter::BPlus));

        let findings = vec![
            finding(Category::Tls, Severity::Critical),
            finding(Category::Tls, Severity::Critical),
        ];
        let grades = grade_categories(&all_ran(), &findings);
        assert_eq!(grade_of(&grades, Category::Tls).score, Some(0));
    }

    /// Regression: wikipedia.org's web score lost 22 points, 12 of them to
    /// four Low hardening findings.
    #[test]
    fn low_findings_together_cost_at_most_one_medium() {
        let lows = |n| vec![finding(Category::Web, Severity::Low); n];
        let score = |f: &[Finding]| grade_of(&grade_categories(&all_ran(), f), Category::Web).score;
        assert_eq!(score(&lows(3)), Some(91));
        assert_eq!(score(&lows(4)), Some(90));
        assert_eq!(score(&lows(9)), Some(90));
        let mut mixed = lows(5);
        mixed.push(finding(Category::Web, Severity::Medium));
        assert_eq!(score(&mixed), Some(80));
    }

    #[test]
    fn categories_are_graded_incomplete_or_not_applicable() {
        let runs = vec![
            ran("a", Category::Email),
            incomplete("b", Category::Email),
            incomplete("c", Category::Dns),
            na("d", Category::Takeover),
        ];
        let grades = grade_categories(&runs, &[]);
        assert_eq!(grades.len(), 6);
        assert_eq!(
            grade_of(&grades, Category::Email).state,
            CategoryState::Graded
        );
        assert_eq!(
            grade_of(&grades, Category::Dns).state,
            CategoryState::Incomplete
        );
        assert_eq!(grade_of(&grades, Category::Dns).score, None);
        assert_eq!(
            grade_of(&grades, Category::Takeover).state,
            CategoryState::NotApplicable
        );
        // No run at all reads as not applicable, never as a pass.
        assert_eq!(
            grade_of(&grades, Category::Web).state,
            CategoryState::NotApplicable
        );
    }

    #[test]
    fn overall_is_the_weighted_mean_of_graded_categories() {
        // Web 70 (weight 20) + every other ran category 100.
        let findings = vec![
            finding(Category::Web, Severity::Medium),
            finding(Category::Web, Severity::Medium),
            finding(Category::Web, Severity::Medium),
        ];
        let grades = grade_categories(&all_ran(), &findings);
        let o = overall(&grades, &findings, true).unwrap();
        // (70*20 + 100*80) / 100 = 94
        assert_eq!(o.score, 94);
        assert_eq!(o.letter, Letter::A);
        assert_eq!(o.capped_by, None);
    }

    #[test]
    fn ungraded_categories_drop_out_and_weights_renormalise() {
        // Only Registration (weight 10) graded, at 90.
        let runs = vec![
            ran("r", Category::Registration),
            incomplete("e", Category::Email),
        ];
        let findings = vec![finding(Category::Registration, Severity::Medium)];
        let grades = grade_categories(&runs, &findings);
        assert_eq!(overall(&grades, &findings, false).unwrap().score, 90);
    }

    #[test]
    fn a_critical_caps_at_f_and_a_high_caps_at_c() {
        let crit = vec![finding(Category::Takeover, Severity::Critical)];
        let o = overall(&grade_categories(&all_ran(), &crit), &crit, true).unwrap();
        assert_eq!(o.letter, Letter::F);
        assert_eq!(o.capped_by, Some(Severity::Critical));

        let high = vec![finding(Category::Email, Severity::High)];
        let o = overall(&grade_categories(&all_ran(), &high), &high, true).unwrap();
        assert_eq!(o.letter, Letter::C);
        assert_eq!(o.capped_by, Some(Severity::High));
    }

    /// Regression: github.com graded A+ (95) with a Medium finding (a
    /// 1024-bit DKIM key) and three email checks that did not finish.
    #[test]
    fn a_plus_needs_nothing_above_low_and_every_check_finished() {
        let medium = vec![finding(Category::Email, Severity::Medium)];
        let o = overall(&grade_categories(&all_ran(), &medium), &medium, true).unwrap();
        assert_eq!(o.score, 98);
        assert_eq!(o.letter, Letter::A);
        assert_eq!(o.capped_by, Some(Severity::Medium));
        assert!(!o.capped_incomplete);

        let low = vec![finding(Category::Email, Severity::Low)];
        let o = overall(&grade_categories(&all_ran(), &low), &low, true).unwrap();
        assert_eq!(o.letter, Letter::APlus);

        let o = overall(&grade_categories(&all_ran(), &low), &low, false).unwrap();
        assert_eq!(o.letter, Letter::A);
        assert_eq!(o.capped_by, None);
        assert!(o.capped_incomplete);

        // Both reasons are reported when both apply.
        let o = overall(&grade_categories(&all_ran(), &medium), &medium, false).unwrap();
        assert_eq!(o.letter, Letter::A);
        assert_eq!(o.capped_by, Some(Severity::Medium));
        assert!(o.capped_incomplete);
    }

    /// Regression: the mean was truncated, so 94.67 read as 94.
    #[test]
    fn the_overall_score_is_rounded_to_the_nearest_point() {
        // Email 97 (weight 20) and Registration 90 (weight 10):
        // (97*20 + 90*10) / 30 = 94.67.
        let runs = vec![ran("r", Category::Registration), ran("e", Category::Email)];
        let f = vec![
            finding(Category::Email, Severity::Low),
            finding(Category::Registration, Severity::Medium),
        ];
        assert_eq!(
            overall(&grade_categories(&runs, &f), &f, true)
                .unwrap()
                .score,
            95
        );
        // And 92.33 rounds down.
        let f = vec![
            finding(Category::Email, Severity::Medium),
            finding(Category::Registration, Severity::Low),
        ];
        assert_eq!(
            overall(&grade_categories(&runs, &f), &f, true)
                .unwrap()
                .score,
            92
        );
    }

    #[test]
    fn top_fixes_rank_by_letter_then_points() {
        let findings = vec![
            Finding::new("email.a.high", Category::Email, Severity::High, "h", "a"),
            Finding::new("web.b.medium", Category::Web, Severity::Medium, "h", "b"),
            Finding::new("dns.c.low", Category::Dns, Severity::Low, "h", "c"),
            Finding::new("dns.d.info", Category::Dns, Severity::Info, "h", "d"),
        ];
        let runs = all_ran();
        let current = overall(&grade_categories(&runs, &findings), &findings, true).unwrap();
        // 100 - (25*20 + 10*20 + 3*15) / 100 = 92.55 → 93, held at C.
        assert_eq!((current.score, current.letter), (93, Letter::C));
        let fixes = top_fixes(&runs, &findings, true, &current);
        let got: Vec<_> = fixes.iter().map(|g| (g.id, g.points, g.letter)).collect();
        assert_eq!(
            got,
            vec![
                ("email.a.high", 5, Letter::A),
                ("web.b.medium", 2, Letter::C),
            ],
            "the Low gains nothing after rounding and is left out"
        );
    }

    #[test]
    fn categories_count_the_checks_that_ran_and_applied() {
        let runs = vec![
            ran("a", Category::Email),
            incomplete("b", Category::Email),
            incomplete("c", Category::Email),
            na("d", Category::Email),
        ];
        let g = grade_of(&grade_categories(&runs, &[]), Category::Email).clone();
        assert_eq!((g.checks_ran, g.checks_total), (1, 3));
    }

    #[test]
    fn a_cap_that_does_not_lower_the_grade_is_not_reported() {
        // Score already below C: the High cap changes nothing.
        let findings: Vec<Finding> = Category::ALL
            .iter()
            .flat_map(|&c| [finding(c, Severity::High), finding(c, Severity::High)])
            .collect();
        let o = overall(&grade_categories(&all_ran(), &findings), &findings, true).unwrap();
        assert_eq!(o.score, 50);
        assert_eq!(o.letter, Letter::F);
        assert_eq!(o.capped_by, None);
    }

    #[test]
    fn nothing_graded_means_no_overall() {
        let runs = vec![incomplete("a", Category::Email)];
        assert_eq!(overall(&grade_categories(&runs, &[]), &[], false), None);
    }

    #[test]
    fn passed_requires_a_grade() {
        assert!(!passed(None, &[], None));
    }

    #[test]
    fn passed_fails_on_critical_or_below_threshold() {
        let a = OverallGrade {
            score: 90,
            letter: Letter::A,
            capped_by: None,
            capped_incomplete: false,
        };
        assert!(passed(Some(&a), &[], None));
        assert!(passed(Some(&a), &[], Some(Letter::A)));
        assert!(!passed(Some(&a), &[], Some(Letter::APlus)));
        let crit = vec![finding(Category::Tls, Severity::Critical)];
        assert!(!passed(Some(&a), &crit, None));
    }
}
