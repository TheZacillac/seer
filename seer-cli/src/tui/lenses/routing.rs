//! Routing lens — each address with its origin AS, prefix and RPKI state.
use ratatui::layout::Constraint;
use ratatui::style::Style;
use ratatui::widgets::{Cell, Row};
use seer_core::output::sanitize_line;
use seer_core::RpkiStatus;

use crate::tui::action::LensData;
use crate::tui::theme::Theme;
use crate::tui::widgets::page::{Block, Page, TableBlock};

pub fn page(theme: &Theme, data: &LensData) -> Option<Page> {
    let LensData::Routing(r) = data else {
        return None;
    };
    let count = |status: RpkiStatus| r.addresses.iter().filter(|a| a.rpki == status).count();
    let invalid = count(RpkiStatus::Invalid);
    let color = if invalid > 0 {
        theme.red
    } else if count(RpkiStatus::NotFound) > 0 || count(RpkiStatus::Unknown) > 0 {
        theme.yellow
    } else {
        theme.green
    };
    let rpki_color = |status: RpkiStatus| match status {
        RpkiStatus::Valid => theme.green,
        RpkiStatus::Invalid => theme.red,
        RpkiStatus::NotFound => theme.yellow,
        RpkiStatus::Unknown => theme.overlay0,
    };
    let page = Page::new("Routing", color)
        .push(Block::Kv {
            key_color: color,
            rows: vec![
                ("addresses", r.addresses.len().to_string()),
                ("RPKI valid", count(RpkiStatus::Valid).to_string()),
                ("RPKI invalid", invalid.to_string()),
                ("no ROA", count(RpkiStatus::NotFound).to_string()),
                ("unknown", count(RpkiStatus::Unknown).to_string()),
            ],
        })
        .push_if(!r.notes.is_empty(), || Block::Note {
            text: r.notes.join("  ·  "),
            color: theme.overlay0,
        });
    if r.addresses.is_empty() {
        return Some(page);
    }
    let rows = r
        .addresses
        .iter()
        .map(|a| {
            let roles: Vec<&str> = a.roles.iter().map(|role| role.as_str()).collect();
            let (origin, prefix) = match &a.origin {
                Some(o) => {
                    let name = o.name.as_deref().map(sanitize_line).unwrap_or_default();
                    (
                        format!("AS{} {name}", o.asn).trim_end().to_string(),
                        sanitize_line(&o.prefix),
                    )
                }
                None => ("—".to_string(), "—".to_string()),
            };
            Row::new(vec![
                Cell::from(a.address.to_string()),
                Cell::from(roles.join(",")),
                Cell::from(origin),
                Cell::from(prefix),
                Cell::from(a.rpki.as_str()).style(Style::default().fg(rpki_color(a.rpki))),
            ])
        })
        .collect();
    let table = TableBlock::new(
        vec!["ADDRESS", "ROLE", "ORIGIN", "PREFIX", "RPKI"],
        vec![
            Constraint::Percentage(24),
            Constraint::Length(10),
            Constraint::Percentage(34),
            Constraint::Percentage(22),
            Constraint::Length(10),
        ],
        rows,
    );
    Some(page.push(Block::Gap).push(Block::Panel(
        Page::new("Addresses", theme.overlay0).push(Block::Table(table)),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::test_util::render_text;
    use crate::tui::widgets::page as draw;
    use seer_core::{AddressRole, RouteOrigin, RoutedAddress, RoutingReport};

    #[test]
    fn shows_each_address_with_origin_and_rpki_state() {
        let theme = Theme::frappe();
        let data = LensData::Routing(Box::new(RoutingReport {
            domain: "example.com".into(),
            addresses: vec![
                RoutedAddress {
                    address: "192.0.2.1".parse().expect("ip"),
                    roles: vec![AddressRole::Web, AddressRole::Mx],
                    hosts: vec!["example.com".into()],
                    origin: Some(RouteOrigin {
                        asn: 64500,
                        prefix: "192.0.2.0/24".into(),
                        name: Some("EXAMPLE-NET".into()),
                        country: None,
                    }),
                    rpki: RpkiStatus::Invalid,
                },
                RoutedAddress {
                    address: "198.51.100.7".parse().expect("ip"),
                    roles: vec![AddressRole::Ns],
                    hosts: vec!["ns1.example.com".into()],
                    origin: None,
                    rpki: RpkiStatus::Unknown,
                },
            ],
            notes: vec![],
        }));
        let s = render_text(100, 16, |f| {
            if let Some(p) = page(&theme, &data) {
                draw::draw(f, f.area(), &theme, p, false);
            }
        });
        assert!(s.contains("AS64500 EXAMPLE-NET"), "{s}");
        assert!(s.contains("192.0.2.0/24") && s.contains("invalid"), "{s}");
        assert!(s.contains("198.51.100.7") && s.contains("unknown"), "{s}");
        assert!(s.contains("web,mx"), "{s}");
    }
}
