//! `seer logs export`: the local log files gathered into one JSON report
//! for a bug report or an incident write-up.
//!
//! The report is one JSON object, written as it is read so a large log
//! never sits in memory:
//!
//! ```text
//! {"header": {...}, "entries": [
//! {...},
//! {...}
//! ], "summary": {...}}
//! ```
//!
//! - `header`: seer version, OS and architecture, export time, the filters
//!   used and the log settings. It never carries an API key, a webhook URL
//!   or any other config value; with `redact` the log directory (a path
//!   with the user's name in it) is left out too.
//! - `entries`: the log lines that pass the filters, oldest first, each the
//!   JSON object the file holds.
//! - `summary`: the files read, the entries written, and the lines skipped
//!   because they were not a JSON log line.
//!
//! Redaction replaces domain names, IP addresses and email addresses in
//! every value except `timestamp`, `level` and `target` with
//! `[redacted:<8 hex>]`: a SHA-256 of the lowercased value under a salt
//! drawn fresh for each export, so one name gets one token throughout a
//! report (patterns stay visible) but tokens cannot be matched across
//! reports or reversed by hashing likely names. The home directory is
//! replaced by `~` first, so paths in log fields don't carry the user's name.
//!
//! Export only reads the local files and writes to the writer it is given.

use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_resolver::proto::dnssec::crypto::Digest;
use hickory_resolver::proto::dnssec::DigestType;
use jiff::Timestamp;
use serde::Serialize;
use serde_json::Value;

use super::{FileLogSettings, LogFile};
use crate::error::{Result, SeerError};

/// Version of the report layout; raised when a field changes meaning.
pub const FORMAT_VERSION: u32 = 1;

/// A log line's level, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// `TRACE`
    Trace,
    /// `DEBUG`
    Debug,
    /// `INFO`
    Info,
    /// `WARN`
    Warn,
    /// `ERROR`
    Error,
}

impl Level {
    /// Parses a level name, case-insensitively (`warning` is `warn`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Which lines an export keeps, and whether it redacts them.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// Only lines at or after this instant.
    pub since: Option<Timestamp>,
    /// Only lines at this level or more severe.
    pub min_level: Option<Level>,
    /// Replace domain names, IP addresses and email addresses with tokens.
    pub redact: bool,
}

/// What an export wrote, as its `summary` records it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExportSummary {
    /// The log files read, by name.
    pub files: Vec<String>,
    /// Entries written to the report.
    pub entries: usize,
    /// Lines that passed no filter because they could not be read as a
    /// JSON log line (text written by an older seer, a torn last line).
    pub skipped_lines: usize,
    /// Files that could not be opened, with the reason.
    pub unreadable_files: Vec<String>,
}

#[derive(Serialize)]
struct Header<'a> {
    report: &'static str,
    format_version: u32,
    seer_version: &'static str,
    os: &'static str,
    arch: &'static str,
    exported_at: String,
    filters: Filters,
    settings: Settings<'a>,
}

#[derive(Serialize)]
struct Filters {
    since: Option<String>,
    min_level: Option<Level>,
    redacted: bool,
}

#[derive(Serialize)]
struct Settings<'a> {
    enabled: bool,
    level: &'a str,
    retention_days: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    dir: Option<String>,
}

/// Writes the report for `files` (as [`super::log_files`] lists them) to
/// `out`, keeping the lines `options` selects. `now` is the export time
/// recorded in the header.
///
/// # Errors
///
/// Writing to `out` failed. A log file that cannot be opened is not an error: it is
/// listed in the summary's `unreadable_files`.
pub fn export_to<W: Write>(
    mut out: W,
    files: &[LogFile],
    settings: &FileLogSettings,
    options: &ExportOptions,
    now: Timestamp,
) -> Result<ExportSummary> {
    let redactor = if options.redact {
        Some(Redactor {
            salt: rand::random(),
            home: home_forms(std::env::home_dir()),
        })
    } else {
        None
    };

    let header = Header {
        report: "seer-logs",
        format_version: FORMAT_VERSION,
        seer_version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        exported_at: now.to_string(),
        filters: Filters {
            since: options.since.map(|t| t.to_string()),
            min_level: options.min_level,
            redacted: options.redact,
        },
        settings: Settings {
            enabled: settings.enabled,
            level: &settings.level,
            retention_days: settings.retention_days,
            dir: (!options.redact).then(|| settings.dir.display().to_string()),
        },
    };

    let io = |e: std::io::Error| SeerError::Other(format!("writing the log export: {e}"));
    let json = |e: serde_json::Error| SeerError::Other(format!("writing the log export: {e}"));

    out.write_all(b"{\"header\":").map_err(io)?;
    serde_json::to_writer(&mut out, &header).map_err(json)?;
    out.write_all(b",\"entries\":[").map_err(io)?;

    let mut summary = ExportSummary::default();
    for file in files {
        let reader = match std::fs::File::open(&file.path) {
            Ok(f) => std::io::BufReader::new(f),
            Err(e) => {
                summary.unreadable_files.push(format!("{}: {e}", file.name));
                continue;
            }
        };
        summary.files.push(file.name.clone());
        for line in reader.lines() {
            // A line that is not UTF-8 is as unreadable as one that is not
            // JSON; an I/O error mid-file ends that file.
            let line = match line {
                Ok(line) => line,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    summary.skipped_lines += 1;
                    continue;
                }
                Err(e) => {
                    summary.unreadable_files.push(format!("{}: {e}", file.name));
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let Some(mut entry) = parse_entry(&line) else {
                summary.skipped_lines += 1;
                continue;
            };
            if !keep(&entry, options) {
                continue;
            }
            if let Some(redactor) = &redactor {
                redactor.redact_entry(&mut entry.value);
            }
            out.write_all(if summary.entries == 0 { b"\n" } else { b",\n" })
                .map_err(io)?;
            serde_json::to_writer(&mut out, &entry.value).map_err(json)?;
            summary.entries += 1;
        }
    }

    out.write_all(b"\n],\"summary\":").map_err(io)?;
    serde_json::to_writer(&mut out, &summary).map_err(json)?;
    out.write_all(b"}\n").map_err(io)?;
    out.flush().map_err(io)?;
    Ok(summary)
}

/// One log line, read back.
struct Entry {
    value: Value,
    timestamp: Timestamp,
    level: Level,
}

/// A JSON log line as tracing-subscriber writes it: an object with a
/// parseable `timestamp` and `level`. Anything else is `None`.
fn parse_entry(line: &str) -> Option<Entry> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let timestamp = object.get("timestamp")?.as_str()?.parse().ok()?;
    let level = Level::parse(object.get("level")?.as_str()?)?;
    Some(Entry {
        value,
        timestamp,
        level,
    })
}

fn keep(entry: &Entry, options: &ExportOptions) -> bool {
    options.since.is_none_or(|since| entry.timestamp >= since)
        && options.min_level.is_none_or(|min| entry.level >= min)
}

/// Parses `--since`: a span back from `now` (`30m`, `12h`, `7d`, `2w`) or
/// a date (`2026-12-01`, read as midnight UTC) or an RFC 3339 instant.
///
/// # Errors
///
/// Anything else, with a message naming the accepted forms.
pub fn parse_since(s: &str, now: Timestamp) -> std::result::Result<Timestamp, String> {
    let s = s.trim();
    let bad = || {
        format!(
            "invalid --since `{s}`: use a span such as 30m, 12h, 7d or 2w, \
             a date (2026-12-01) or an RFC 3339 time"
        )
    };
    if let Some(unit) = s.chars().last().filter(char::is_ascii_alphabetic) {
        let digits = &s[..s.len() - 1];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let n: i64 = digits.parse().map_err(|_| bad())?;
            let secs = match unit.to_ascii_lowercase() {
                'm' => 60,
                'h' => 3_600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return Err(bad()),
            };
            let span = jiff::SignedDuration::from_secs(n.checked_mul(secs).ok_or_else(bad)?);
            return now.checked_sub(span).map_err(|_| bad());
        }
    }
    if let Ok(ts) = s.parse::<Timestamp>() {
        return Ok(ts);
    }
    if let Ok(date) = s.parse::<jiff::civil::Date>() {
        return format!("{date}T00:00:00Z").parse().map_err(|_| bad());
    }
    Err(bad())
}

static_regex! {
    /// One alternation, so a single left-to-right pass tokenizes each
    /// value: emails, then IPv6 candidates (validated in code; the first
    /// form ends in a dotted quad, as `::ffff:192.0.2.1` does), IPv4,
    /// domain names. Names may be Unicode (`пример.рф`), not just ASCII:
    /// `\p{M}` and the two joiners are part of Indic, Thai and NFD labels.
    SENSITIVE = r"(?i)(?P<email>[\p{L}\p{M}\p{N}._%+-]+@[\p{L}\p{M}\p{N}-]+(?:\.[\p{L}\p{M}\p{N}-]+)*\.\p{L}[\p{L}\p{M}\p{N}-]+)|(?P<v6>(?:[0-9a-f]{0,4}:){2,6}(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})|(?P<v4>\b(?:\d{1,3}\.){3}\d{1,3}\b)|(?P<domain>(?:[\p{L}\p{N}\p{So}\x{1F3FB}-\x{1F3FF}↔_](?:[\p{L}\p{M}\p{N}\p{So}\x{1F3FB}-\x{1F3FF}↔_\u200C\u200D-]{0,61}[\p{L}\p{M}\p{N}\p{So}\x{1F3FB}-\x{1F3FF}↔])?\.)+\p{L}(?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])\b\.?)";
}

/// Top-level keys never redacted: they carry no remote value and the
/// report is useless without them.
const KEEP_KEYS: [&str; 3] = ["timestamp", "level", "target"];

struct Redactor {
    salt: [u8; 16],
    /// The home directory as it appears in a value (plain, and with `Debug`'s
    /// escaped backslashes on Windows), replaced by `~` before the pattern
    /// pass: paths in log fields carry the user's name.
    home: Vec<String>,
}

/// The spellings of `home` that a log value may hold, longest first; none
/// for a missing or root home (replacing `/` would mangle every path).
fn home_forms(home: Option<std::path::PathBuf>) -> Vec<String> {
    let Some(plain) = home
        .map(|h| h.display().to_string())
        .filter(|h| h.trim_end_matches(['/', '\\']).len() > 1)
    else {
        return Vec::new();
    };
    let escaped = plain.replace('\\', "\\\\");
    if escaped == plain {
        vec![plain]
    } else {
        vec![escaped, plain]
    }
}

impl Redactor {
    fn redact_entry(&self, entry: &mut Value) {
        if let Value::Object(map) = entry {
            for (key, value) in map.iter_mut() {
                if !KEEP_KEYS.contains(&key.as_str()) {
                    self.redact_value(value);
                }
            }
        }
    }

    fn redact_value(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                let mut text = std::mem::take(s);
                for home in &self.home {
                    if text.contains(home.as_str()) {
                        text = text.replace(home.as_str(), "~");
                    }
                }
                *s = self.redact_str(&text);
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.redact_value(v)),
            Value::Object(map) => map.values_mut().for_each(|v| self.redact_value(v)),
            _ => {}
        }
    }

    fn redact_str(&self, s: &str) -> String {
        SENSITIVE
            .replace_all(s, |caps: &regex::Captures<'_>| {
                let Some(m) = caps.get(0) else {
                    return String::new();
                };
                let text = m.as_str();
                let sensitive = if caps.name("v6").is_some() {
                    // `seer_core::dns` and `12:30:45` match the candidate
                    // pattern; only a whole token that parses is an address.
                    let before = s[..m.start()].chars().next_back();
                    let after = s[m.end()..].chars().next();
                    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                    !word(before) && !word(after) && text.parse::<Ipv6Addr>().is_ok()
                } else if caps.name("v4").is_some() {
                    text.parse::<Ipv4Addr>().is_ok()
                } else {
                    true
                };
                if sensitive {
                    self.token(text)
                } else if let Some((head, tail)) =
                    text.split_once(':').filter(|_| caps.name("v6").is_some())
                {
                    // A candidate that is no address may still hold one
                    // after its first colon (`peer:2001:db8::1`,
                    // `12:30:192.0.2.1`): redact what follows.
                    format!("{head}:{}", self.redact_str(tail))
                } else {
                    text.to_string()
                }
            })
            .into_owned()
    }

    fn token(&self, text: &str) -> String {
        let normal = text.trim_end_matches('.').to_lowercase();
        let mut bytes = self.salt.to_vec();
        bytes.extend_from_slice(normal.as_bytes());
        let hex: String = Digest::new(&bytes, DigestType::SHA256)
            .map(|d| d.as_ref()[..4].iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_else(|_| "xxxxxxxx".to_string());
        format!("[redacted:{hex}]")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::logging::SettingSource;
    use std::path::PathBuf;

    fn settings(dir: &std::path::Path) -> FileLogSettings {
        FileLogSettings {
            enabled: true,
            enabled_source: SettingSource::Config,
            level: "info".to_string(),
            level_source: SettingSource::Config,
            retention_days: 14,
            dir: dir.to_path_buf(),
        }
    }

    fn line(ts: &str, level: &str, message: &str) -> String {
        serde_json::json!({
            "timestamp": ts,
            "level": level,
            "fields": { "message": message },
            "target": "seer_core::lookup",
        })
        .to_string()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("seer-log-export-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run(dir: &std::path::Path, options: &ExportOptions) -> (Value, ExportSummary) {
        let files = super::super::log_files(dir, "seer").unwrap();
        let mut out = Vec::new();
        let now: Timestamp = "2026-12-10T12:00:00Z".parse().unwrap();
        let summary = export_to(&mut out, &files, &settings(dir), options, now).unwrap();
        (serde_json::from_slice(&out).unwrap(), summary)
    }

    #[test]
    fn export_is_one_json_document_oldest_first_with_header_and_summary() {
        let dir = temp_dir("doc");
        std::fs::write(
            dir.join("seer.log.2026-12-09"),
            format!(
                "{}\nnot json at all\n",
                line("2026-12-09T08:00:00.000001Z", "INFO", "first")
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("seer.log.2026-12-10"),
            line("2026-12-10T08:00:00Z", "WARN", "second") + "\n",
        )
        .unwrap();
        // Another app's file in a shared directory is not ours to export.
        std::fs::write(
            dir.join("tome.log.2026-12-10"),
            line("2026-12-10T09:00:00Z", "ERROR", "x"),
        )
        .unwrap();

        let (doc, summary) = run(&dir, &ExportOptions::default());
        assert_eq!(doc["header"]["report"], "seer-logs");
        assert_eq!(doc["header"]["format_version"], FORMAT_VERSION);
        assert_eq!(doc["header"]["seer_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(doc["header"]["exported_at"], "2026-12-10T12:00:00Z");
        assert_eq!(doc["header"]["settings"]["dir"], dir.display().to_string());
        let messages: Vec<_> = doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["fields"]["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages, ["first", "second"]);
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.skipped_lines, 1);
        assert_eq!(
            summary.files,
            ["seer.log.2026-12-09", "seer.log.2026-12-10"]
        );
        assert_eq!(doc["summary"]["entries"], 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_log_is_still_a_valid_document() {
        let dir = temp_dir("empty");
        let (doc, summary) = run(&dir, &ExportOptions::default());
        assert_eq!(doc["entries"].as_array().unwrap().len(), 0);
        assert!(summary.files.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn since_and_level_filter_entries() {
        let dir = temp_dir("filter");
        let body = [
            line("2026-12-01T00:00:00Z", "ERROR", "old error"),
            line("2026-12-10T00:00:00Z", "DEBUG", "new debug"),
            line("2026-12-10T01:00:00Z", "WARN", "new warn"),
            line("2026-12-10T02:00:00Z", "ERROR", "new error"),
        ]
        .join("\n");
        std::fs::write(dir.join("seer.log.2026-12-10"), body).unwrap();
        let options = ExportOptions {
            since: Some("2026-12-09T00:00:00Z".parse().unwrap()),
            min_level: Some(Level::Warn),
            redact: false,
        };
        let (doc, _) = run(&dir, &options);
        let messages: Vec<_> = doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["fields"]["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages, ["new warn", "new error"]);
        assert_eq!(doc["header"]["filters"]["min_level"], "warn");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redaction_hides_names_addresses_and_the_directory_but_keeps_structure() {
        let dir = temp_dir("redact");
        let entry = serde_json::json!({
            "timestamp": "2026-12-10T00:00:00Z",
            "level": "DEBUG",
            "fields": {
                "message": "resolved Example.COM. to 93.184.215.14 and 2606:2800:21f:cb07:6820:80da:af6b:8b2c",
                "contact": "hostmaster@example.com",
                "other": "example.com again",
            },
            "target": "seer_core::dns::resolver",
            "span": { "domain": "mail.example.org", "name": "lookup" },
        });
        std::fs::write(dir.join("seer.log.2026-12-10"), entry.to_string()).unwrap();
        let (doc, _) = run(
            &dir,
            &ExportOptions {
                redact: true,
                ..ExportOptions::default()
            },
        );
        let text = doc.to_string();
        for secret in [
            "example.com",
            "Example.COM",
            "93.184.215.14",
            "2606:2800",
            "hostmaster",
            "mail.example.org",
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        let e = &doc["entries"][0];
        assert_eq!(e["target"], "seer_core::dns::resolver", "target is kept");
        assert_eq!(e["level"], "DEBUG");
        assert_eq!(e["span"]["name"], "lookup", "plain words are kept");
        // One name, one token, whatever its case or trailing dot.
        let message = e["fields"]["message"].as_str().unwrap();
        let token = message.split_whitespace().nth(1).unwrap();
        assert!(token.starts_with("[redacted:"), "{message}");
        assert_eq!(
            e["fields"]["other"].as_str().unwrap(),
            format!("{token} again")
        );
        assert!(
            doc["header"]["settings"].get("dir").is_none(),
            "the home path is left out"
        );
        assert_eq!(doc["header"]["filters"]["redacted"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redaction_leaves_rust_paths_times_and_versions_alone() {
        let r = Redactor {
            salt: [0; 16],
            home: Vec::new(),
        };
        for keep in [
            "seer_core::dns::resolver",
            "took 12:30:45",
            "seer 0.63.0",
            "timeout after 1.5s",
        ] {
            assert_eq!(r.redact_str(keep), keep);
        }
        assert_ne!(r.redact_str("server ::1 refused"), "server ::1 refused");
        assert_ne!(r.redact_str("[2001:db8::1]:53"), "[2001:db8::1]:53");
    }

    /// Regression: `::ffff:192.0.2.1` kept `.0.2.1`, and non-ASCII names
    /// and emails were left whole.
    #[test]
    fn redaction_covers_embedded_ipv4_and_unicode_names() {
        let r = Redactor {
            salt: [0; 16],
            home: Vec::new(),
        };
        for (line, secrets) in [
            ("connect to ::ffff:192.0.2.1 failed", &["192", "0.2.1"][..]),
            ("addr 2001:db8::192.0.2.1", &["2001", "0.2.1"]),
            ("at 12:30:192.0.2.1", &["192.0.2.1"]),
            ("lookup пример.рф failed", &["пример", "рф"]),
            ("user bob@exämple.com", &["bob", "exämple"]),
            ("münchen.de answered", &["münchen"]),
            ("lookup हिन्दी.com failed", &["हिन्", "com"]),
            ("lookup उदाहरण.भारत failed", &["उदाहरण", "भार"]),
            ("lookup 💩.la failed", &["💩", "la"]),
            ("lookup 👍🏽.ws failed", &["👍", "🏽", "ws"]),
            ("lookup ↔.ws failed", &["↔", "ws"]),
            ("lookup i❤\u{FE0F}.ws failed", &["i❤", "ws"]),
            ("lookup ไทยที่.ไทย failed", &["ไทย"]),
            ("lookup mu\u{308}nchen.de failed", &["nchen", "mu"]),
            ("lookup නම\u{0DCA}\u{200D}රී.com failed", &["නම", "com"]),
            ("peer:2001:db8::1 refused", &["2001", "db8"]),
            ("v=spf1 ip6:2001:db8:85a3::/48 -all", &["2001", "85a3"]),
            ("nameserver:2606:4700:4700::1111", &["2606", "4700"]),
            (
                "lookup mail_server.example.com via",
                &["mail_server", "example"],
            ),
        ] {
            let out = r.redact_str(line);
            assert!(out.contains("[redacted:"), "{line} -> {out}");
            for secret in secrets {
                assert!(!out.contains(secret), "{line} -> {out}");
            }
        }
        assert_eq!(r.token("Пример.РФ"), r.token("пример.рф"));
        for kept in ["seer_core::dns", "12:30:45"] {
            assert_eq!(r.redact_str(kept), kept);
        }
    }

    /// Regression: `SENSITIVE` uses `\p{L}`/`\p{N}`, which need regex's
    /// `unicode-gencat`. Test builds turn on every Unicode feature through
    /// insta, so the pattern compiles here even when a normal build would
    /// panic; this checks the feature list the normal build gets instead.
    #[test]
    fn the_workspace_regex_has_the_unicode_classes_sensitive_uses() {
        assert!(SENSITIVE.as_str().contains(r"\p{"));
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");
        // A published crate's tests run without the workspace manifest.
        let Ok(text) = std::fs::read_to_string(manifest) else {
            return;
        };
        let toml: toml::Table = text.parse().unwrap();
        let features = &toml["workspace"]["dependencies"]["regex"]["features"];
        assert!(
            features
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_str() == Some("unicode-gencat")),
            "{features}"
        );
    }

    /// Regression: a redacted export kept `/home/<user>/` in path fields,
    /// both as `%path` (plain) and `?path` (`Debug`, quoted).
    #[test]
    fn redaction_replaces_the_home_directory() {
        let r = Redactor {
            salt: [0; 16],
            home: home_forms(Some("/home/zac".into())),
        };
        let mut entry = serde_json::json!({
            "fields": {
                "path": "/home/zac/.seer/history.json",
                "message": "Loaded config",
                "debug": "\"/home/zac/.seer/config.toml\"",
            }
        });
        r.redact_entry(&mut entry);
        let out = entry.to_string();
        assert!(!out.contains("zac"), "{out}");
        assert!(out.contains("~/.seer/"), "{out}");
        assert!(home_forms(Some("/".into())).is_empty());
        assert_eq!(
            home_forms(Some(r"C:\Users\zac".into())),
            [r"C:\\Users\\zac", r"C:\Users\zac"]
        );
    }

    #[test]
    fn tokens_differ_between_exports() {
        let a = Redactor {
            salt: [1; 16],
            home: Vec::new(),
        };
        let b = Redactor {
            salt: [2; 16],
            home: Vec::new(),
        };
        assert_ne!(a.token("example.com"), b.token("example.com"));
        assert_eq!(a.token("example.com"), a.token("EXAMPLE.com."));
    }

    #[test]
    fn since_accepts_spans_dates_and_instants() {
        let now: Timestamp = "2026-12-10T12:00:00Z".parse().unwrap();
        let at = |s: &str| parse_since(s, now).unwrap().to_string();
        assert_eq!(at("30m"), "2026-12-10T11:30:00Z");
        assert_eq!(at("12h"), "2026-12-10T00:00:00Z");
        assert_eq!(at("7d"), "2026-12-03T12:00:00Z");
        assert_eq!(at("2w"), "2026-11-26T12:00:00Z");
        assert_eq!(at("2026-12-01"), "2026-12-01T00:00:00Z");
        assert_eq!(at("2026-12-01T06:00:00Z"), "2026-12-01T06:00:00Z");
        for bad in ["", "7", "7x", "d", "yesterday", "-3d"] {
            assert!(parse_since(bad, now).is_err(), "{bad}");
        }
    }

    #[test]
    fn levels_parse_and_order() {
        assert_eq!(Level::parse("WARNING"), Some(Level::Warn));
        assert_eq!(Level::parse("nope"), None);
        assert!(Level::Error > Level::Warn && Level::Debug > Level::Trace);
    }
}
