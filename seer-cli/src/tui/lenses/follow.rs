//! Follow lens — live DNS monitor: progress gauge + change log table.
use ratatui::layout::Constraint;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Row;
use seer_core::output::sanitize_line;

use crate::tui::app::SPIN;
use crate::tui::panes::FollowState;
use crate::tui::theme::{Theme, Tone};
use crate::tui::widgets::page::{Block, Page, TableBlock};
use crate::tui::widgets::{dot, gauge, or_dash};

pub fn page(theme: &Theme, follow: &FollowState, next: Option<(usize, u64)>, spin: usize) -> Page {
    // Title and gauge describe the run on screen; the Options box shows the
    // settings the NEXT run will use, so editing Count after a run can't
    // produce e.g. "20/5 done".
    let total = follow.run_total(next.map_or(0, |(n, _)| n));
    let interval = follow
        .last_run
        .or(next)
        .map(|(_, secs)| secs)
        .unwrap_or_default();
    let title = format!("Follow · {interval}s interval · {total} checks");

    let ratio = if total > 0 {
        (follow.log.len() as f64 / total as f64).min(1.0)
    } else {
        0.0
    };
    let gauge_label = format!("{}/{} done", follow.log.len(), total);
    let gauge_line = gauge::line(theme, ratio, 30, theme.teal, Some(&gauge_label));
    let spin_text = if follow.running {
        format!("  {} polling…", SPIN[spin % SPIN.len()])
    } else {
        "  idle".to_string()
    };
    let status_line = Line::from(vec![Span::styled(
        spin_text,
        Style::default().fg(if follow.running {
            theme.teal
        } else {
            theme.overlay0
        }),
    )]);

    // An idle Follow has nothing on screen to say how a run begins.
    let mut head = vec![gauge_line, status_line];
    if !follow.running && follow.log.is_empty() {
        head.push(Line::from(Span::styled(
            "  ↵ to start",
            Style::default().fg(theme.overlay0),
        )));
    }

    let log = Page::new("Change Log", theme.teal);
    let log = if follow.log.is_empty() {
        log.push(Block::Lines(vec![Line::from(vec![Span::styled(
            "waiting for first check…",
            Style::default()
                .fg(theme.overlay0)
                .add_modifier(Modifier::ITALIC),
        )])]))
    } else {
        let rows = follow
            .log
            .iter()
            .map(|it| {
                // An errored iteration (NXDOMAIN/timeout/resolver failure) has
                // empty records and changed=false; without inspecting it.error
                // it would paint identically to a healthy no-A-record check.
                // Surface the failure.
                let (a_record, delta) = if !it.success() {
                    let msg = it.error.as_deref().unwrap_or("error");
                    (
                        sanitize_line(msg).chars().take(40).collect::<String>(),
                        dot::line(theme, Tone::Fail, "ERROR"),
                    )
                } else {
                    let a = sanitize_line(&or_dash(it.records.first().map(|r| r.format_short())));
                    let d = if it.changed {
                        dot::line(theme, Tone::Warn, "CHANGED")
                    } else {
                        dot::line(theme, Tone::Ok, "—")
                    };
                    (a, d)
                };
                Row::new(vec![
                    Line::from(it.iteration.to_string()),
                    Line::from(it.timestamp.strftime("%H:%M:%S").to_string()),
                    Line::from(a_record),
                    delta,
                ])
            })
            .collect();
        log.push(Block::Table(
            TableBlock::new(
                vec!["#", "TIME", "A RECORD", "Δ"],
                vec![
                    Constraint::Length(4),
                    Constraint::Length(10),
                    Constraint::Percentage(50),
                    Constraint::Min(10),
                ],
                rows,
            )
            .unit("checks"),
        ))
    };
    Page::new(title, theme.teal)
        .push(Block::Lines(head))
        .push(Block::Gap)
        .push(Block::Panel(log))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::widgets::page;

    /// Draw this lens's page as the TUI does.
    fn render(
        f: &mut ratatui::Frame,
        area: ratatui::layout::Rect,
        theme: &Theme,
        follow: &FollowState,
        spin: usize,
    ) {
        let next = Some((20, 30));
        page::draw(f, area, theme, page(theme, follow, next, spin), false);
    }
    use crate::tui::test_util::render_text;
    use jiff::Timestamp;
    use seer_core::dns::FollowIteration;

    fn make_iteration(iteration: usize, record_value: &str, changed: bool) -> FollowIteration {
        use seer_core::dns::{DnsRecord, RecordData};
        use seer_core::RecordType;

        let records = if record_value.is_empty() {
            vec![]
        } else {
            vec![DnsRecord {
                name: "example.com".into(),
                record_type: RecordType::A,
                ttl: 300,
                data: RecordData::A {
                    address: record_value.into(),
                },
            }]
        };

        FollowIteration {
            iteration,
            total_iterations: 5,
            timestamp: Timestamp::now(),
            records,
            changed,
            added: if changed {
                vec![record_value.into()]
            } else {
                vec![]
            },
            removed: vec![],
            error: None,
            failed_types: vec![],
        }
    }

    #[test]
    fn renders_a_record_in_log() {
        let theme = Theme::frappe();
        let mut follow = FollowState::default();
        follow.push(make_iteration(1, "1.2.3.4", false));
        follow.push(make_iteration(2, "1.2.3.4", true));

        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &follow, 0));
        assert!(
            text.contains("1.2.3.4"),
            "rendered buffer should contain A record IP"
        );
    }

    #[test]
    fn renders_error_iteration_as_failure_not_healthy() {
        // An errored iteration (empty records, changed=false) must NOT be
        // painted like a healthy no-record check; it should surface the error.
        let theme = Theme::frappe();
        let mut follow = FollowState::default();
        follow.push(FollowIteration {
            iteration: 1,
            total_iterations: 5,
            timestamp: Timestamp::now(),
            records: vec![],
            changed: false,
            added: vec![],
            removed: vec![],
            error: Some("NXDOMAIN".into()),
            failed_types: vec![],
        });

        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &follow, 0));
        assert!(
            text.contains("ERROR"),
            "errored iteration should render an ERROR marker"
        );
        assert!(
            text.contains("NXDOMAIN"),
            "errored iteration should surface the error message"
        );
    }

    #[test]
    fn spinner_animates_with_app_spin_index() {
        // The polling spinner was hardcoded to SPIN[0], so it froze on the
        // first frame for the whole run while every other loading indicator
        // in the TUI animates via app.spin (2026-07-11 review).
        let theme = Theme::frappe();
        let follow = FollowState {
            running: true,
            ..Default::default()
        };

        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &follow, 3));
        assert!(
            text.contains(SPIN[3]),
            "spinner should render the current animation frame"
        );
    }

    #[test]
    fn gauge_uses_the_runs_total_not_the_edited_count() {
        // After a 20-check run, editing Count to 5 must not turn the finished
        // run's gauge into "20/5 done".
        let theme = Theme::frappe();
        let mut follow = FollowState {
            last_run: Some((20, 30)),
            ..Default::default()
        };
        for i in 1..=20 {
            let mut it = make_iteration(i, "1.2.3.4", false);
            it.total_iterations = 20;
            follow.push(it);
        }

        // The Count option now reads 5; the finished run's own total wins.
        let text = render_text(80, 20, |f| {
            page::draw(
                f,
                f.area(),
                &theme,
                page(&theme, &follow, Some((5, 30)), 0),
                false,
            );
        });
        assert!(text.contains("20/20 done"), "got: {text}");
        assert!(!text.contains("20/5"), "got: {text}");
        assert!(text.contains("20 checks"), "title shows the run's count");
    }

    #[test]
    fn an_idle_follow_says_how_to_start() {
        let theme = Theme::frappe();
        let idle = FollowState::default();
        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &idle, 0));
        assert!(text.contains("↵ to start"), "got: {text}");
        let running = FollowState {
            running: true,
            ..Default::default()
        };
        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &running, 0));
        assert!(!text.contains("↵ to start"), "got: {text}");
    }

    #[test]
    fn renders_waiting_when_log_empty() {
        let theme = Theme::frappe();
        let follow = FollowState::default();

        let text = render_text(80, 20, |f| render(f, f.area(), &theme, &follow, 0));
        assert!(
            text.contains("waiting"),
            "empty log should show 'waiting' placeholder"
        );
    }
}
