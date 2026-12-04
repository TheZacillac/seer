//! Request counters in the Prometheus text format, served at `/metrics`.
//!
//! Off unless `[server] metrics = true`, and then only for the API key:
//! the counts say which routes are in use and how they fail, which is the
//! operator's to know. The request log already times every request;
//! [`Metrics::record`] is called from the same place, with the same
//! labels — the route *pattern* (never the raw path, so the label set is
//! bounded by the route table) and the status code.
//!
//! The format is written by hand: two counter families and a
//! sum-and-count pair need no metrics library.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

/// Per-route totals. Cheap to share: one short lock per request.
#[derive(Debug, Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Requests by (route pattern, status code).
    requests: BTreeMap<(String, u16), u64>,
    /// Seconds spent and requests seen, by route pattern.
    durations: BTreeMap<String, (f64, u64)>,
}

impl Metrics {
    /// Counts one finished request.
    pub fn record(&self, route: &str, status: u16, elapsed: Duration) {
        // A poisoned lock only means a panic elsewhere mid-update; the
        // counters are still usable.
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *inner
            .requests
            .entry((route.to_string(), status))
            .or_default() += 1;
        let duration = inner.durations.entry(route.to_string()).or_default();
        duration.0 += elapsed.as_secs_f64();
        duration.1 += 1;
    }

    /// The counters in the Prometheus text exposition format (0.0.4).
    pub fn render(&self) -> String {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        out.push_str("# HELP seer_requests_total Requests served, by route and status.\n");
        out.push_str("# TYPE seer_requests_total counter\n");
        for ((route, status), count) in &inner.requests {
            let _ = writeln!(
                out,
                "seer_requests_total{{route=\"{}\",status=\"{status}\"}} {count}",
                escape(route)
            );
        }
        out.push_str(
            "# HELP seer_request_duration_seconds Time spent serving requests, by route.\n",
        );
        out.push_str("# TYPE seer_request_duration_seconds summary\n");
        for (route, (seconds, count)) in &inner.durations {
            let route = escape(route);
            let _ = writeln!(
                out,
                "seer_request_duration_seconds_sum{{route=\"{route}\"}} {seconds}"
            );
            let _ = writeln!(
                out,
                "seer_request_duration_seconds_count{{route=\"{route}\"}} {count}"
            );
        }
        out
    }
}

/// Escapes a label value (backslash, quote, newline). Route patterns are
/// the server's own text, so this is a guard, not a filter.
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_route_and_status_and_sums_durations() {
        let metrics = Metrics::default();
        metrics.record("/lookup/{domain}", 200, Duration::from_millis(250));
        metrics.record("/lookup/{domain}", 200, Duration::from_millis(750));
        metrics.record("/lookup/{domain}", 429, Duration::ZERO);
        metrics.record("unmatched", 404, Duration::ZERO);
        let text = metrics.render();
        assert!(
            text.contains(r#"seer_requests_total{route="/lookup/{domain}",status="200"} 2"#),
            "{text}"
        );
        assert!(text.contains(r#"seer_requests_total{route="/lookup/{domain}",status="429"} 1"#));
        assert!(text.contains(r#"seer_requests_total{route="unmatched",status="404"} 1"#));
        assert!(text.contains(r#"seer_request_duration_seconds_sum{route="/lookup/{domain}"} 1"#));
        assert!(text.contains(r#"seer_request_duration_seconds_count{route="/lookup/{domain}"} 3"#));
        // Every sample line is preceded by its family's TYPE line.
        assert!(text.starts_with("# HELP seer_requests_total"));
        assert!(text.contains("# TYPE seer_request_duration_seconds summary"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
