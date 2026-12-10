//! Blocklists lens — the verdict, what was checked, and every listing.
use ratatui::layout::Constraint;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Row;
use seer_core::output::sanitize_line;

use crate::tui::action::LensData;
use crate::tui::theme::Theme;
use crate::tui::widgets::page::{Block, Page, TableBlock};

pub fn page(theme: &Theme, data: &LensData) -> Option<Page> {
    let LensData::Blocklist(r) = data else {
        return None;
    };
    // An unanswered list leaves the verdict open, so it is not "clean".
    let (verdict, color) = if r.listed {
        ("LISTED", theme.red)
    } else if r.unavailable.is_empty() {
        ("NOT LISTED", theme.green)
    } else {
        ("NOT LISTED (some lists did not answer)", theme.yellow)
    };
    let targets: Vec<String> = r
        .targets
        .iter()
        .map(|t| format!("{} ({})", sanitize_line(&t.value), t.role.as_str()))
        .collect();
    let mut page = Page::new("Blocklists", color)
        .push(Block::Lines(vec![Line::from(Span::styled(
            verdict,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ))]))
        .push(Block::Kv {
            key_color: color,
            rows: vec![
                ("targets", targets.join(", ")),
                ("lists answered", r.lists_checked.to_string()),
                ("listings", r.listings.len().to_string()),
            ],
        });
    if !r.unavailable.is_empty() {
        let lists: Vec<String> = r
            .unavailable
            .iter()
            .map(|u| format!("{} ({})", u.list, u.reason))
            .collect();
        page = page.push(Block::Note {
            text: format!("No verdict from: {}", lists.join("  ·  ")),
            color: theme.yellow,
        });
    }
    page = page.push_if(!r.notes.is_empty(), || Block::Note {
        text: r.notes.join("  ·  "),
        color: theme.overlay0,
    });
    if r.listings.is_empty() {
        return Some(page);
    }
    let rows = r
        .listings
        .iter()
        .map(|l| {
            Row::new(vec![
                sanitize_line(&l.target),
                sanitize_line(&l.list),
                sanitize_line(&l.codes.join(", ")),
            ])
        })
        .collect();
    let table = TableBlock::new(
        vec!["TARGET", "LIST", "CODES"],
        vec![
            Constraint::Percentage(35),
            Constraint::Percentage(40),
            Constraint::Percentage(25),
        ],
        rows,
    );
    Some(page.push(Block::Gap).push(Block::Panel(
        Page::new("Listings", theme.red).push(Block::Table(table)),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::test_util::render_text;
    use crate::tui::widgets::page as draw;
    use seer_core::{BlocklistListing, BlocklistReport, UnavailableBlocklist};

    fn report() -> BlocklistReport {
        BlocklistReport {
            domain: "example.com".into(),
            targets: vec![],
            listings: vec![],
            lists_checked: 5,
            unavailable: vec![],
            listed: false,
            unchecked: vec![],
            notes: vec![],
        }
    }

    fn text(r: BlocklistReport) -> String {
        let theme = Theme::frappe();
        let data = LensData::Blocklist(Box::new(r));
        render_text(80, 16, |f| {
            if let Some(p) = page(&theme, &data) {
                draw::draw(f, f.area(), &theme, p, false);
            }
        })
    }

    #[test]
    fn shows_listings_and_the_verdict() {
        let mut r = report();
        r.listed = true;
        r.listings.push(BlocklistListing {
            target: "192.0.2.25".into(),
            list: "Spamhaus ZEN".into(),
            zone: "zen.spamhaus.org".into(),
            codes: vec!["127.0.0.2".into()],
        });
        let s = text(r);
        assert!(s.contains("LISTED") && !s.contains("NOT LISTED"), "{s}");
        assert!(
            s.contains("192.0.2.25") && s.contains("Spamhaus ZEN"),
            "{s}"
        );
    }

    #[test]
    fn an_unanswered_list_is_not_reported_as_clean() {
        let mut r = report();
        r.unavailable.push(UnavailableBlocklist {
            list: "Spamhaus ZEN".into(),
            zone: "zen.spamhaus.org".into(),
            reason: "refused".into(),
        });
        let s = text(r);
        assert!(s.contains("some lists did not answer"), "{s}");
        assert!(s.contains("No verdict from: Spamhaus ZEN"), "{s}");
    }
}
