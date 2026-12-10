//! Live ccTLD WHOIS health sweep — a maintainer tool, not part of the library.
//!
//! For every ccTLD in the catalog (IDN ccTLDs by A-label) it picks a probe domain known to
//! be registered (the first of `nic.<tld>`, `google.<tld>`, `google.com.<tld>`,
//! `google.co.<tld>` that has NS records), runs a single-attempt
//! [`WhoisClient::lookup`] and sorts the outcome into one bucket:
//!
//! | Bucket | Meaning | Usual fix |
//! |--------|---------|-----------|
//! | `ok` | registrar + dates/status + nameservers parsed | — |
//! | `partial` | some fields parsed, some missing | registry parser |
//! | `unparsed` | reply received, no fields parsed | registry parser |
//! | `false_not_found` | "no match" for a domain with live NS | query format or server |
//! | `refused` | rate-limit / access-denied banner | none, or guidance |
//! | `service_retired` | "TLD not supported" / retirement notice | move to no-WHOIS lists |
//! | `unreachable` | connect / DNS / timeout failure | server map |
//! | `error` | any other client error | case by case |
//! | `no_probe` | no candidate domain has NS records | pass `--probe` |
//! | `no_whois` | catalogued as having no port-43 service | — (not queried) |
//!
//! Classification reuses the parser's own predicates, so a bucket reflects
//! what `seer whois` would actually show. Raw replies land in
//! `<out>/raw/<tld>.txt` (fixture material for new parsers), the parsed
//! result in `<out>/parsed/<tld>.json` and every row in `<out>/report.json`.
//!
//! ## Accuracy checks
//!
//! A bucket says a field was *found*, not that it is *right*. Each answered
//! row also carries:
//!
//! - `unsourced` — parsed values that do not appear in the raw reply
//!   (registrar, nameservers, and dates checked against the usual
//!   renderings, ±1 day for timezone shifts). A hit usually means a value
//!   was taken from the wrong line or a date's day and month were swapped.
//! - `rdap` (with `--rdap`) — the probe's RDAP record from the registry
//!   compared against WHOIS: dates more than a day apart and differing
//!   nameserver sets land in `mismatch`. RDAP lands in `<out>/rdap/<tld>.json`.
//!
//! ```text
//! cargo run -p seer-core --example whois_sweep -- \
//!     [--out DIR] [--only uk,de,...] [--probe tld=domain ...] [--concurrency N]
//!     [--nameserver SPEC] [--dns-qps N] [--rdap]
//! ```
//!
//! Probe selection sends up to four NS queries per ccTLD, so they are
//! paced to stay polite to the upstream. If a run turns into `no_probe` rows
//! full of timeouts from some point on, check the network before the tool:
//! IPS rule sets (e.g. Suricata ET "query to abused TLD" rules) drop every
//! later query to a resolver once it has seen a name under `.su`, `.tk`, …
//! — one `nic.su` query was enough when this was first run. Sweep from an
//! unfiltered network, or `--only` the affected ccTLDs once the block ages
//! out, with a fresh `--nameserver`.
//!
//! NS queries are paced to `--dns-qps` (default 10); WHOIS queries are not,
//! since each goes to a different registry.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use jiff::{SignedDuration, Timestamp};
use seer_core::tld::is_cctld;
use seer_core::whois::{all_tlds, get_whois_server};
use seer_core::{
    DnsResolver, RdapClient, RdapResponse, RecordType, SeerError, WhoisClient, WhoisResponse,
};
use serde_json::{json, Value};

const DEFAULT_CONCURRENCY: usize = 8;
const DEFAULT_DNS_QPS: u32 = 10;
const PROBE_PREFIXES: &[&str] = &["nic", "google", "google.com", "google.co"];
/// ccTLDs whose first candidate has NS records but is not an ordinary
/// registration, or that have no candidate at all (`--probe` overrides
/// these too). `nic.cn` is a CNNIC
/// reserved name: its WHOIS says it "can not be registered online".
/// `nic.vg` is delegated but absent from the registry (WHOIS and RDAP both
/// say not found), and `nic.im` is the registry's own record, which lacks
/// the "Domain Details" every registration carries.
const PINNED_PROBES: &[(&str, &str)] = &[
    ("cn", "google.cn"),
    ("im", "google.im"),
    // No candidate exists under .mo or .nc: registrations there use other
    // names (`bnu.com.mo` is a bank, `lagoon.nc` an ISP).
    ("mo", "bnu.com.mo"),
    ("nc", "lagoon.nc"),
    ("vg", "google.vg"),
    // IDN ccTLDs: none of the candidates is registered under them, so each
    // probe is a delegated name taken from certificate-transparency logs
    // (2026-12-02; .香港, .موريتانيا, .بارت, .تونس, .ລາວ and .فلسطين
    // 2026-12-10). When one lapses its row turns `no_probe`: pin another.
    // .عمان, .ڀارت and .مليسيا have no name in the logs yet (#180).
    ("xn--2scrj9c", "xn--3rc1db9db0c1fd7bsg.xn--2scrj9c"),
    ("xn--3hcrj9c", "xn--3hcraanbb1icc.xn--3hcrj9c"),
    ("xn--45br5cyl", "xn--45baa7azfwo.xn--45br5cyl"),
    ("xn--45brj9c", "xn--w5bge4evcdb.xn--45brj9c"),
    ("xn--4dbrk0ce", "xn--4dbci3g.xn--4dbrk0ce"),
    ("xn--90a3ac", "xn--c1avg.xn--90a3ac"),
    ("xn--90ae", "xn--80ajiqg.xn--90ae"),
    ("xn--90ais", "xn--80aaanetzf8a.xn--90ais"),
    (
        "xn--clchc0ea0b2g2a9gcd",
        "xn--rlcus7b3d.xn--clchc0ea0b2g2a9gcd",
    ),
    ("xn--d1alf", "xn--80apagbgit9a.xn--d1alf"),
    ("xn--e1a4c", "xn--80aaejtrn.xn--e1a4c"),
    ("xn--fiqz9s", "xn--5nqs33exqxrdc.xn--fiqz9s"),
    ("xn--fpcrj9c3d", "xn--gocah9dud8c6b6czg.xn--fpcrj9c3d"),
    ("xn--gecrj9c", "xn--ydcrb1cwbd8gbdb3l.xn--gecrj9c"),
    ("xn--h2breg3eve", "xn--11by0av0at5becfj.xn--h2breg3eve"),
    ("xn--h2brj9c", "xn--v1bi8e2bybb.xn--h2brj9c"),
    (
        "xn--h2brj9c8c",
        "xn--i1b1b5boo7a8awb0ejh6grdd.xn--h2brj9c8c",
    ),
    ("xn--j1amh", "xn--90adfczrijrn.xn--j1amh"),
    ("xn--j6w193g", "xn--v2q.xn--j6w193g"),
    ("xn--l1acc", "xn--80agkf3b.xn--l1acc"),
    ("xn--lgbbat1ad8j", "xn--mgbagxi7ih7b.xn--lgbbat1ad8j"),
    ("xn--mgba3a4f16a", "xn--mgbw.xn--mgba3a4f16a"),
    ("xn--mgbaam7a8h", "xn--mgbfb0ao5a4i.xn--mgbaam7a8h"),
    ("xn--mgbah1a3hjkrd", "xn--igbicb2n.xn--mgbah1a3hjkrd"),
    ("xn--mgbbh1a", "xn--mgbab3c5e7n3t.xn--mgbbh1a"),
    ("xn--mgbbh1a71e", "xn--mgba1gd2x6cux.xn--mgbbh1a71e"),
    ("xn--mgberp4a5d4ar", "xn--ngbkm4h.xn--mgberp4a5d4ar"),
    ("xn--mgbtx2b", "xn--lgbg2gm.xn--mgbtx2b"),
    ("xn--mix891f", "xn--hxtn65b60jolc.xn--mix891f"),
    ("xn--o3cw4h", "xn--42cl2bj2hxbd2g.xn--o3cw4h"),
    ("xn--ogbpf8fl", "xn---10-ozed7cr5cze1b.xn--ogbpf8fl"),
    ("xn--p1ai", "xn--j1ail.xn--p1ai"),
    ("xn--pgbs0dh", "xn--mgbkt.xn--pgbs0dh"),
    ("xn--q7ce6a", "xn--y6c3ac6gwa.xn--q7ce6a"),
    ("xn--qxa6a", "xn--qxakev.xn--qxa6a"),
    ("xn--rvc1e0am3e", "xn--0wcdw7d5a.xn--rvc1e0am3e"),
    ("xn--s9brj9c", "xn--g9b7dva0r.xn--s9brj9c"),
    ("xn--wgbl6a", "xn--mgbb1axc6dgmmhu0a.xn--wgbl6a"),
    ("xn--xkc2dl3a5ee0h", "xn--hlc4aa8im2a.xn--xkc2dl3a5ee0h"),
    ("xn--y9a3aq", "xn--y9a1at4d.xn--y9a3aq"),
    ("xn--yfro4i67o", "xn--blq86k2rdk3uukao23j1qb.xn--yfro4i67o"),
    ("xn--ygbi2ammx", "xn--ngbw4bm3ab.xn--ygbi2ammx"),
];

struct Args {
    out: PathBuf,
    only: Option<Vec<String>>,
    probes: HashMap<String, String>,
    concurrency: usize,
    nameserver: Option<String>,
    dns_qps: u32,
    rdap: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        out: PathBuf::from("target/whois-sweep"),
        only: None,
        probes: HashMap::new(),
        concurrency: DEFAULT_CONCURRENCY,
        nameserver: None,
        dns_qps: DEFAULT_DNS_QPS,
        rdap: false,
    };
    for (tld, domain) in PINNED_PROBES {
        args.probes
            .insert((*tld).to_string(), (*domain).to_string());
    }
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--rdap" => args.rdap = true,
            "--out" => args.out = PathBuf::from(value()?),
            "--only" => {
                args.only = Some(
                    value()?
                        .split(',')
                        .map(|s| s.trim().to_lowercase())
                        .collect(),
                );
            }
            "--probe" => {
                let v = value()?;
                let (tld, domain) = v.split_once('=').ok_or("--probe takes tld=domain")?;
                args.probes
                    .insert(tld.to_lowercase(), domain.to_lowercase());
            }
            "--concurrency" => {
                args.concurrency = value()?
                    .parse::<usize>()
                    .map_err(|e| e.to_string())?
                    .clamp(1, 32);
            }
            "--nameserver" => args.nameserver = Some(value()?),
            "--dns-qps" => {
                args.dns_qps = value()?
                    .parse::<u32>()
                    .map_err(|e| e.to_string())?
                    .clamp(1, 100);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(args)
}

/// Shared token bucket of one: every NS query waits for the next tick.
struct Pacer(tokio::sync::Mutex<tokio::time::Interval>);

impl Pacer {
    fn new(qps: u32) -> Self {
        let mut interval = tokio::time::interval(Duration::from_secs(1) / qps);
        // A stall must not be followed by a catch-up burst.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self(tokio::sync::Mutex::new(interval))
    }

    async fn wait(&self) {
        self.0.lock().await.tick().await;
    }
}

/// Every ccTLD in the catalog, IDN ones as A-labels (the catalog lists an
/// IDN TLD under both forms; sweeping the U-label too would query twice).
fn cctlds(only: Option<&[String]>) -> Vec<&'static str> {
    all_tlds()
        .iter()
        .copied()
        .filter(|t| t.is_ascii() && is_cctld(t))
        .filter(|t| only.is_none_or(|o| o.iter().any(|x| x == t)))
        .collect()
}

/// First candidate with NS records at its own name, i.e. a registered zone.
/// `Err` carries each candidate's DNS error so a resolver failure is never
/// mistaken for "nothing registered".
async fn find_probe(
    dns: &DnsResolver,
    pacer: &Pacer,
    tld: &str,
    pinned: Option<&String>,
    nameserver: Option<&str>,
) -> Result<String, String> {
    if let Some(domain) = pinned {
        return Ok(domain.clone());
    }
    let mut errors = Vec::new();
    for prefix in PROBE_PREFIXES {
        let candidate = format!("{prefix}.{tld}");
        pacer.wait().await;
        match dns.resolve(&candidate, RecordType::NS, nameserver).await {
            Ok(records) if !records.is_empty() => return Ok(candidate),
            Ok(_) => errors.push(format!("{candidate}: no NS")),
            Err(e) => errors.push(format!("{candidate}: {e}")),
        }
    }
    Err(errors.join("; "))
}

/// Names of the core fields the parser failed to extract.
fn missing_fields(r: &WhoisResponse) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if r.registrar.is_none() {
        missing.push("registrar");
    }
    if r.creation_date.is_none() {
        missing.push("created");
    }
    if r.expiration_date.is_none() {
        missing.push("expires");
    }
    if r.nameservers.is_empty() {
        missing.push("nameservers");
    }
    if r.status.is_empty() {
        missing.push("status");
    }
    missing
}

fn classify_response(r: &WhoisResponse) -> (&'static str, String) {
    let missing = missing_fields(r);
    // Mirrors `availability::classify_fallback`: a reply carrying any
    // registration signal (the parser's `is_thin` fields) is a record, and
    // only a thin reply is read for refusal / "no match" banners — full
    // records routinely contain "Reserved by", "access denied" ToS text etc.
    let thin = r.registrar.is_none()
        && r.creation_date.is_none()
        && r.expiration_date.is_none()
        && r.nameservers.is_empty();
    let bucket = if r.registry_unavailable() {
        "service_retired"
    } else if r.has_core_data() {
        "ok"
    } else if !thin || !r.status.is_empty() {
        "partial"
    } else if r.is_available() || r.indicates_not_found() {
        "false_not_found"
    } else if r.indicates_registry_refusal() {
        "refused"
    } else {
        "unparsed"
    };
    let detail = if missing.is_empty() {
        String::new()
    } else {
        format!("missing: {}", missing.join(","))
    };
    (bucket, detail)
}

/// Lowercased, comma-free, whitespace-collapsed, trailing-dot-free form for
/// substring checks, so `NS1.Example.COM.` matches `ns1.example.com` across
/// line wraps and `Inc.` matches `, Inc.`.
fn norm(s: &str) -> String {
    s.replace(',', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches('.')
        .to_lowercase()
}

/// Whether some common rendering of `date` (or the day either side, for a
/// registry that prints local time) appears in the normalized raw reply.
fn date_in_raw(raw: &str, date: Timestamp) -> bool {
    const FORMATS: &[&str] = &[
        "%Y-%m-%d",
        "%d.%m.%Y",
        "%d/%m/%Y",
        "%Y%m%d",
        "%Y.%m.%d",
        "%Y/%m/%d",
        "%d-%m-%Y",
        "%d-%b-%Y",
        "%d %b %Y",
        "%b %d %Y",
        "%b %e %Y",
        "%e %b %Y",
        "%d-%B-%Y",
        "%d %B %Y",
        "%B %d %Y",
        "%B %e %Y",
        "%e %B %Y",
        "%a %b %d",
        "%a %b %e",
        // Traficom (.fi) `16.2.1999`, KISA (.kr) `2007. 03. 02.`
        "%-d.%-m.%Y",
        "%Y. %m. %d",
        // METU (.tr) `2001-Aug-23`
        "%Y-%b-%d",
    ];
    // Nominet (.gg/.je) `24th April 1997`, `01st January`
    let ordinal = |d: Timestamp| {
        let suffix = match d.strftime("%d").to_string().as_str() {
            "01" | "21" | "31" => "st",
            "02" | "22" => "nd",
            "03" | "23" => "rd",
            _ => "th",
        };
        [
            norm(&d.strftime(&format!("%d{suffix} %B %Y")).to_string()),
            norm(&d.strftime(&format!("%-d{suffix} %B %Y")).to_string()),
        ]
    };
    let days = [
        Some(date),
        date.checked_sub(SignedDuration::from_hours(24)).ok(),
        date.checked_add(SignedDuration::from_hours(24)).ok(),
    ];
    days.into_iter().flatten().any(|d| {
        FORMATS
            .iter()
            .map(|f| norm(&d.strftime(f).to_string()))
            .chain(ordinal(d))
            .any(|rendered| raw.contains(&rendered))
    })
}

/// Parsed values that the raw reply does not back up.
fn unsourced(r: &WhoisResponse) -> Vec<String> {
    let raw = norm(&r.raw_response);
    let mut out = Vec::new();
    if let Some(reg) = &r.registrar {
        if !raw.contains(&norm(reg)) {
            out.push(format!("registrar={reg}"));
        }
    }
    for ns in &r.nameservers {
        if !raw.contains(&norm(ns)) {
            out.push(format!("ns={ns}"));
        }
    }
    let dates = [
        ("created", r.creation_date),
        ("expires", r.expiration_date),
        ("updated", r.updated_date),
    ];
    for (name, date) in dates {
        if let Some(d) = date {
            if !date_in_raw(&raw, d) {
                out.push(format!("{name}={}", d.strftime("%Y-%m-%d")));
            }
        }
    }
    out
}

/// Nameserver names compared as a set, case- and trailing-dot-insensitive.
fn ns_set(names: &[String]) -> std::collections::BTreeSet<String> {
    names.iter().map(|n| norm(n)).collect()
}

/// Disagreements between the WHOIS parse and the registry's RDAP record.
/// A field only one side carries is not a disagreement.
fn rdap_mismatches(w: &WhoisResponse, r: &RdapResponse) -> Vec<String> {
    let mut out = Vec::new();
    let dates = [
        ("created", w.creation_date, r.creation_date()),
        ("expires", w.expiration_date, r.expiration_date()),
    ];
    for (name, wd, rd) in dates {
        if let (Some(wd), Some(rd)) = (wd, rd) {
            if wd.duration_since(rd).as_hours().abs() > 36 {
                out.push(format!(
                    "{name}: whois={} rdap={}",
                    wd.strftime("%Y-%m-%d"),
                    rd.strftime("%Y-%m-%d")
                ));
            }
        }
    }
    let (wns, rns) = (ns_set(&w.nameservers), ns_set(&r.nameserver_names()));
    if !wns.is_empty() && !rns.is_empty() && wns != rns {
        out.push(format!("ns: whois={wns:?} rdap={rns:?}"));
    }
    out
}

/// Fetches RDAP for `probe` and compares it with the WHOIS parse. `None`
/// when the TLD has no RDAP service in the bootstrap.
async fn rdap_check(
    rdap: &RdapClient,
    tld: &str,
    probe: &str,
    w: &WhoisResponse,
    dir: &std::path::Path,
) -> Option<Value> {
    rdap.get_rdap_base_url_for_tld(tld).await?;
    Some(match rdap.lookup_domain(probe).await {
        Ok(r) => {
            if let Ok(s) = serde_json::to_string_pretty(&r) {
                let _ = tokio::fs::write(dir.join(format!("{tld}.json")), s).await;
            }
            let mismatch = rdap_mismatches(w, &r);
            json!({
                "status": if mismatch.is_empty() { "match" } else { "mismatch" },
                "mismatch": mismatch,
                "registrar": r.get_registrar(),
            })
        }
        Err(e) => json!({ "status": "error", "error": e.to_string() }),
    })
}

fn classify_error(e: &SeerError) -> &'static str {
    match e {
        SeerError::WhoisConnectionFailed(_) | SeerError::Timeout(_) => "unreachable",
        SeerError::WhoisError(m) if m.contains("failed to resolve") => "unreachable",
        SeerError::WhoisServerNotFound(_) => "no_whois",
        _ => "error",
    }
}

/// Clients and settings every per-TLD task shares.
struct Sweep {
    whois: WhoisClient,
    dns: DnsResolver,
    pacer: Pacer,
    nameserver: Option<String>,
    /// Set with `--rdap`.
    rdap: Option<RdapClient>,
    out: PathBuf,
}

async fn sweep_one(tld: &'static str, pinned: Option<String>, ctx: Arc<Sweep>) -> Value {
    let Sweep {
        whois,
        dns,
        pacer,
        nameserver,
        rdap,
        out,
    } = &*ctx;
    let server = get_whois_server(tld).unwrap_or("");
    let row = |bucket: &str, probe: &str, detail: String| json!({ "tld": tld, "bucket": bucket, "server": server, "probe": probe, "detail": detail });
    if server.is_empty() {
        return row("no_whois", "", String::new());
    }
    let probe = match find_probe(dns, pacer, tld, pinned.as_ref(), nameserver.as_deref()).await {
        Ok(p) => p,
        Err(why) => return row("no_probe", "", why),
    };
    match whois.lookup(&probe).await {
        Ok(r) => {
            let (bucket, detail) = classify_response(&r);
            let path = out.join("raw").join(format!("{tld}.txt"));
            if let Err(e) = tokio::fs::write(&path, &r.raw_response).await {
                eprintln!("could not write {}: {e}", path.display());
            }
            if let Ok(s) = serde_json::to_string_pretty(&r) {
                let _ = tokio::fs::write(out.join("parsed").join(format!("{tld}.json")), s).await;
            }
            let mut v = row(bucket, &probe, detail);
            v["answered_by"] = json!(r.whois_server);
            v["bytes"] = json!(r.raw_response.len());
            v["unsourced"] = json!(unsourced(&r));
            if let Some(rdap) = rdap {
                v["rdap"] = rdap_check(rdap, tld, &probe, &r, &out.join("rdap"))
                    .await
                    .unwrap_or_else(|| json!({ "status": "no_rdap" }));
            }
            v
        }
        Err(e) => row(classify_error(&e), &probe, e.to_string()),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return std::process::ExitCode::from(2);
        }
    };
    for sub in ["raw", "parsed", "rdap"] {
        let dir = args.out.join(sub);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!("cannot create {}: {e}", dir.display());
            return std::process::ExitCode::FAILURE;
        }
    }

    // Single attempt: a sweep should see flakiness, not have retries hide it.
    let ctx = Arc::new(Sweep {
        whois: WhoisClient::new().without_retries(),
        dns: DnsResolver::new(),
        pacer: Pacer::new(args.dns_qps),
        nameserver: args.nameserver.clone(),
        rdap: args.rdap.then(|| RdapClient::new().without_retries()),
        out: args.out.clone(),
    });
    let tlds = cctlds(args.only.as_deref());
    eprintln!(
        "sweeping {} ccTLDs, {} at a time",
        tlds.len(),
        args.concurrency
    );

    let mut rows: Vec<Value> = stream::iter(tlds)
        .map(|tld| {
            let pinned = args.probes.get(tld).cloned();
            sweep_one(tld, pinned, ctx.clone())
        })
        .buffer_unordered(args.concurrency)
        .inspect(|row| {
            eprintln!(
                "  {:<4} {}",
                row["tld"].as_str().unwrap_or(""),
                row["bucket"].as_str().unwrap_or("")
            );
        })
        .collect()
        .await;
    rows.sort_by(|a, b| a["tld"].as_str().cmp(&b["tld"].as_str()));

    let report = args.out.join("report.json");
    match serde_json::to_string_pretty(&rows) {
        Ok(s) => {
            if let Err(e) = std::fs::write(&report, s) {
                eprintln!("could not write {}: {e}", report.display());
            }
        }
        Err(e) => eprintln!("could not serialize report: {e}"),
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &rows {
        *counts
            .entry(row["bucket"].as_str().unwrap_or("?"))
            .or_default() += 1;
    }
    println!("\n== summary ==");
    for (bucket, n) in &counts {
        println!("{bucket:<16} {n}");
    }
    println!("\n== needs attention ==");
    for row in rows
        .iter()
        .filter(|r| !matches!(r["bucket"].as_str(), Some("ok" | "no_whois")))
    {
        println!(
            "{:<4} {:<16} {:<28} {:<20} {}",
            row["tld"].as_str().unwrap_or(""),
            row["bucket"].as_str().unwrap_or(""),
            row["server"].as_str().unwrap_or(""),
            row["probe"].as_str().unwrap_or(""),
            row["detail"].as_str().unwrap_or(""),
        );
    }
    println!("\n== accuracy ==");
    for row in &rows {
        let unsourced = row["unsourced"].as_array().filter(|a| !a.is_empty());
        let mismatch = row["rdap"]["mismatch"].as_array().filter(|a| !a.is_empty());
        if unsourced.is_none() && mismatch.is_none() {
            continue;
        }
        let list = |a: Option<&Vec<Value>>| {
            a.map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default()
        };
        println!(
            "{:<4} unsourced: [{}]  rdap: [{}]",
            row["tld"].as_str().unwrap_or(""),
            list(unsourced),
            list(mismatch),
        );
    }
    println!(
        "\nreport: {}  raw/parsed/rdap: {}/{{raw,parsed,rdap}}",
        report.display(),
        args.out.display()
    );
    std::process::ExitCode::SUCCESS
}
