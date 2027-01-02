//! Prints seer's own WHOIS availability verdict for raw replies — the
//! verdict step of `scripts/tld_availability_audit.py`, so that audit runs
//! the shipped [`WhoisResponse::is_available`] instead of a copy of it.
//!
//! Reads one JSON object per stdin line, `{"domain": …, "server": …,
//! "raw": …}`, and writes `true` or `false` per line, in order.
//!
//! ```text
//! cargo run -q -p seer-core --example whois_available < replies.jsonl
//! ```

use std::io::{self, BufRead, Write};

use seer_core::WhoisResponse;

#[derive(serde::Deserialize)]
struct Reply {
    domain: String,
    server: String,
    raw: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let reply: Reply = serde_json::from_str(&line?)?;
        let available =
            WhoisResponse::parse(&reply.domain, &reply.server, &reply.raw).is_available();
        writeln!(out, "{available}")?;
    }
    Ok(())
}
