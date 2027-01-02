//! Regression (INT-1/OUT-1/API-1, third review): `resolve`'s span recorded
//! the queried name, Spamhaus key and all, into every log sink and the OTLP
//! export. seer's own records now name it through `dnsbl::redact`.
//!
//! Its own test binary: the key is read from the environment once per
//! process, and the subscriber has to be the global one (a thread's scoped
//! subscriber misses events when other tests run alongside).
#![cfg(feature = "cli")]
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use seer_core::dns::{DnsResolver, RecordType};
use tracing_subscriber::fmt::format::FmtSpan;

const KEY: &str = "seerintegrationkey01234567";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn seer_spans_name_a_keyed_query_without_the_key() {
    std::env::set_var(seer_core::dnsbl::SPAMHAUS_KEY_ENV, KEY);
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .init();

    // A loopback nameserver is refused before anything is sent, after the
    // span has opened: no network needed.
    let name = format!("2.0.0.127.{KEY}.sbl-xbl.dq.spamhaus.net");
    let resolver = DnsResolver::new();
    let _ = resolver
        .resolve(&name, RecordType::A, Some("127.0.0.1"))
        .await;

    let logged = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("domain=2.0.0.127.<key>.sbl-xbl.dq.spamhaus.net"),
        "{logged}"
    );
    assert!(!logged.contains(KEY), "{logged}");
    assert_eq!(
        seer_core::dnsbl::redact(&name),
        "2.0.0.127.<key>.sbl-xbl.dq.spamhaus.net"
    );
}
