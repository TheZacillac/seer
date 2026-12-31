//! Status lens — big HTTP code + composite health.
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use seer_core::output::{sanitize_line, status_meaning};

use crate::tui::action::LensData;
use crate::tui::theme::Theme;
use crate::tui::widgets::or_dash;
use crate::tui::widgets::page::{Block, Page};

pub fn page(theme: &Theme, data: &LensData) -> Option<Page> {
    let LensData::Status(s) = data else {
        return None;
    };
    let code = or_dash(s.http_status);
    // Coloured by class, as `format_status` does; no answer is a failure.
    let color = match s.http_status {
        Some(200..=299) => theme.green,
        Some(300..=399) => theme.yellow,
        _ => theme.red,
    };
    let mut text = sanitize_line(s.http_status_text.as_deref().unwrap_or_default());
    if let Some(meaning) = s.http_status.and_then(status_meaning) {
        text.push_str(&format!(" — {meaning}"));
    }
    if s.http_status.is_none() {
        let cause = s.errors.iter().find(|e| e.check == "http");
        text = match cause {
            Some(e) => format!("HTTPS failed: {}", sanitize_line(&e.message)),
            None => "HTTPS failed".to_string(),
        };
    }
    let headline = Line::from(vec![
        Span::styled(
            format!("{code} "),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(text, Style::default().fg(theme.subtext)),
    ]);

    // The headline is the HTTPS answer; these say where it came from and
    // what plain HTTP answered.
    let mut rows = vec![("title", or_dash(s.title.as_deref()))];
    if let Some(url) = &s.final_url {
        rows.push(("https at", sanitize_line(url)));
    }
    if let Some(p) = &s.plain_http {
        let to = p.location.as_deref().map(|l| format!(" to {l}"));
        let text = format!("{} {}{}", p.status, p.status_text, to.unwrap_or_default());
        rows.push(("http", sanitize_line(&text)));
    }
    if let Some(c) = &s.certificate {
        rows.push(("ssl issuer", c.issuer.clone()));
        rows.push(("ssl valid", format!("{}d", c.days_until_expiry)));
    }
    if let Some(e) = &s.domain_expiration {
        rows.push(("expires in", format!("{}d", e.days_until_expiry)));
    }
    if let Some(dns) = &s.dns_resolution {
        let resolves = if dns.resolves { "yes" } else { "no" };
        rows.push(("resolves", resolves.to_string()));
    }
    // Every other failed sub-check, so a missing row is never read as fine
    // (the HTTPS one is in the headline).
    for e in s.errors.iter().filter(|e| e.check != "http") {
        let key = match e.check.as_str() {
            "ssl" => "ssl failed",
            "dns" => "dns failed",
            "registration" => "expiry failed",
            _ => "check failed",
        };
        rows.push((key, sanitize_line(&e.message)));
    }
    Some(
        Page::new("Status", theme.green)
            .push(Block::Lines(vec![headline]))
            .push(Block::Gap)
            .push(Block::Kv {
                key_color: theme.green,
                rows,
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::widgets::page;

    /// Draw this lens's page as the TUI does.
    fn render(f: &mut ratatui::Frame, area: ratatui::layout::Rect, theme: &Theme, data: &LensData) {
        if let Some(p) = page(theme, data) {
            page::draw(f, area, theme, p, false);
        }
    }
    use crate::tui::test_util::render_text;
    use seer_core::StatusResponse;

    #[test]
    fn renders_http_code() {
        let theme = Theme::frappe();
        let mut sr = StatusResponse::new("example.com".into());
        sr.http_status = Some(200);
        sr.http_status_text = Some("OK".into());
        let data = LensData::Status(Box::new(sr));
        let text = render_text(60, 8, |f| render(f, f.area(), &theme, &data));
        assert!(text.contains("200"));
    }

    /// Regression: every code was green, a failed HTTPS showed a green `—`
    /// with no cause, and no failed sub-check was shown at all.
    #[test]
    fn codes_are_coloured_by_class_and_failures_are_shown() {
        use seer_core::status::StatusError;
        let theme = Theme::frappe();
        let headline_color = |sr: StatusResponse| {
            let p = page(&theme, &LensData::Status(Box::new(sr))).unwrap();
            let Block::Lines(lines) = &p.blocks[0] else {
                panic!("headline first");
            };
            lines[0].spans[0].style.fg
        };
        let with_code = |code| {
            let mut sr = StatusResponse::new("example.com".into());
            sr.http_status = Some(code);
            sr
        };
        assert_eq!(headline_color(with_code(204)), Some(theme.green));
        assert_eq!(headline_color(with_code(301)), Some(theme.yellow));
        assert_eq!(headline_color(with_code(503)), Some(theme.red));

        let mut sr = StatusResponse::new("example.com".into());
        for (check, message) in [
            ("http", "handshake failed"),
            ("ssl", "refused"),
            ("dns", "timed out"),
        ] {
            sr.errors.push(StatusError {
                check: check.into(),
                message: message.into(),
            });
        }
        assert_eq!(headline_color(sr.clone()), Some(theme.red));
        let data = LensData::Status(Box::new(sr));
        let text = render_text(80, 12, |f| render(f, f.area(), &theme, &data));
        for want in [
            "HTTPS failed: handshake failed",
            "ssl failed",
            "refused",
            "dns failed",
            "timed out",
        ] {
            assert!(text.contains(want), "{want} missing:\n{text}");
        }
    }
}
