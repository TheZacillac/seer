//! The local-state commands — `watch`, `history`, `config` and `logs` — for the CLI
//! and the REPL. Each produces a [`Listing`]: the prose a human reads plus
//! the data behind it, so `--format json|yaml` (and `-q`/`--fields` in the
//! CLI) get a structured document instead of the prose.

use seer_core::colors::CatppuccinExt;
use seer_core::output::{sanitize_line, OutputFormat};
use serde::Serialize;

use crate::ops::{load_history, load_watchlist, state_io, STORE_LOCK};

/// A local-state command's result: `text` for human (and markdown) output,
/// `data` for the structured formats.
pub struct Listing {
    pub text: String,
    pub data: serde_json::Value,
    /// The prose with its remote text escaped for Markdown, for a listing
    /// that shows any.
    markdown: Option<String>,
}

impl Listing {
    fn new<T: Serialize>(text: String, data: &T) -> Self {
        Self {
            text,
            // Serializing plain data structs cannot fail.
            data: serde_json::to_value(data).unwrap_or_default(),
            markdown: None,
        }
    }

    /// The listing in `format`: the data for JSON/YAML, the prose otherwise
    /// (without terminal colours in Markdown).
    pub fn render(&self, format: OutputFormat) -> String {
        crate::payload::structured(&self.data, format).unwrap_or_else(|| match format {
            OutputFormat::Markdown => {
                crate::utils::sanitize_error(self.markdown.as_ref().unwrap_or(&self.text))
            }
            _ => self.text.clone(),
        })
    }
}

/// One `watch add|remove` change, as the structured formats report it.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct WatchChange {
    action: &'static str,
    domain: String,
    /// False when the domain was already (add) or not (remove) watched.
    changed: bool,
}

/// Runs `watch add|remove <domain>...` or `watch list`. `cmd` is how the user
/// invokes watch on this surface (`seer watch` in the CLI, `watch` in the
/// REPL), for the usage errors and the empty-list hint. Every domain is
/// validated before anything is saved, so one bad name changes nothing.
pub async fn watch_edit(action: &str, domains: &[String], cmd: &str) -> Result<Listing, String> {
    let adding = match action {
        "list" => {
            if let Some(extra) = domains.first() {
                return Err(format!("Unexpected argument: {extra}\nUsage: {cmd} list"));
            }
            return Ok(watchlist_listing(&load_watchlist().await?, cmd));
        }
        "add" => true,
        "remove" => false,
        other => {
            return Err(format!(
                "Unknown watch action: {}. Use: add, remove, list",
                other
            ))
        }
    };
    if domains.is_empty() {
        return Err(format!("Usage: {} {} <domain>...", cmd, action));
    }

    // Held from load to save (and moved into the write) so a concurrent
    // store edit cannot interleave; see `STORE_LOCK`.
    let store = STORE_LOCK.lock().await;
    let mut watchlist = load_watchlist().await?;
    let mut changes = Vec::with_capacity(domains.len());
    for domain in domains {
        let changed = if adding {
            watchlist
                .add(domain)
                .map_err(|e| format!("Invalid domain: {}", e))?
        } else {
            watchlist.remove(domain)
        };
        changes.push(WatchChange {
            action: if adding { "add" } else { "remove" },
            // As stored: `WWW.Example.COM` is kept as `www.example.com`.
            domain: seer_core::Watchlist::key(domain),
            changed,
        });
    }
    if changes.iter().any(|c| c.changed) {
        state_io("save watchlist", move || {
            let _store = store;
            watchlist.save()
        })
        .await?;
    }
    let text = changes
        .iter()
        .map(|change| match (adding, change.changed) {
            (true, true) => format!("Added {} to watchlist", change.domain.ctp_green()),
            (true, false) => format!("{} is already in the watchlist", change.domain),
            (false, true) => format!("Removed {} from watchlist", change.domain.ctp_green()),
            (false, false) => format!("{} was not in the watchlist", change.domain),
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Listing::new(text, &changes))
}

/// The `watch list` listing, or the empty-watchlist hint (see [`watch_edit`]
/// for `cmd`); its data is the watchlist itself.
pub fn watchlist_listing(watchlist: &seer_core::Watchlist, cmd: &str) -> Listing {
    let text = if watchlist.domains.is_empty() {
        format!(
            "Watchlist is empty. Use '{} add <domain>' to add domains.",
            cmd
        )
    } else {
        let mut out = format!("Watchlist ({} domains):", watchlist.domains.len());
        for domain in &watchlist.domains {
            out.push_str(&format!("\n  - {}", domain));
        }
        out
    };
    Listing::new(text, watchlist)
}

/// What the check-all `watch` found.
pub enum WatchCheck {
    /// Nothing is watched: the empty-watchlist listing.
    Empty(Listing),
    Report(Box<seer_core::WatchReport>),
}

/// The optional parts of a check-all `watch`, each also switchable under
/// `[watch]` in the config file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchExtras {
    /// Audit every domain (`--audit`).
    pub audit: bool,
    /// Read the CT logs for every domain (`--certs`).
    pub certs: bool,
}

impl WatchExtras {
    /// Reads the flags of a REPL `watch` line: `Some` when every argument
    /// is one of them (so it is the check-all form), `None` otherwise.
    pub fn from_flags(args: &[&str]) -> Option<Self> {
        let mut extras = Self::default();
        for arg in args {
            match *arg {
                "--audit" => extras.audit = true,
                "--certs" => extras.certs = true,
                _ => return None,
            }
        }
        Some(extras)
    }
}

/// Best-effort delivery of a watch report: POSTed to `flag` (`--webhook`),
/// else to `[watch] webhook_url`. Returns the warning to print when the
/// POST failed; a failure never changes the check's result.
pub async fn deliver_watch_report(
    report: &seer_core::WatchReport,
    flag: Option<&str>,
    config: &seer_core::SeerConfig,
) -> Option<String> {
    let url = flag.or(config.watch.webhook_url.as_deref())?;
    let client = seer_core::webhook::WebhookClient::from_config(config);
    let e = client.post_json(url, report).await.err()?;
    Some(format!("webhook delivery failed: {e}"))
}

/// CT log reads run beside each other in a watch: crt.sh throttles.
const WATCH_CERT_CONCURRENCY: usize = 2;

/// Audits run beside each other in a watch: each makes dozens of requests.
const WATCH_AUDIT_CONCURRENCY: usize = 3;

/// The check-all `watch`: every watched domain's expiry and health, with a
/// spinner while it runs. With `audit` (or `[watch] audit = true`), each
/// domain is also audited against the findings its last audited run
/// recorded in `~/.seer/audit-baselines.json`, which is then updated.
pub async fn watch_check(
    config: &seer_core::SeerConfig,
    cmd: &str,
    extras: WatchExtras,
) -> Result<WatchCheck, String> {
    let WatchExtras { audit, certs } = extras;
    let watchlist = load_watchlist().await?;
    if watchlist.domains.is_empty() {
        return Ok(WatchCheck::Empty(watchlist_listing(&watchlist, cmd)));
    }
    let spinner =
        crate::display::Spinner::new(&format!("Checking {} domains", watchlist.domains.len()));
    let mut report = seer_core::check_watchlist_with_config(&watchlist.domains, config).await;
    if audit || config.watch.audit {
        spinner.set_message(&format!("Auditing {} domains", watchlist.domains.len()));
        // Held across the audits: a second watch must not compare against
        // the baselines this one is about to replace.
        let store = STORE_LOCK.lock().await;
        let mut baselines =
            state_io("load audit baselines", seer_core::AuditBaselines::load).await?;
        let auditor = seer_core::Auditor::from_config(config);
        seer_core::audit_watchlist(
            &mut report,
            &auditor,
            &mut baselines,
            seer_core::AuditOptions {
                allow_active: true,
                ..Default::default()
            },
            config.bulk.concurrency.min(WATCH_AUDIT_CONCURRENCY),
        )
        .await;
        state_io("save audit baselines", move || {
            let _store = store;
            baselines.save()
        })
        .await?;
    }
    if certs || config.watch.certs {
        spinner.set_message(&format!(
            "Reading certificate logs for {} domains",
            watchlist.domains.len()
        ));
        let store = STORE_LOCK.lock().await;
        let mut baselines =
            state_io("load certificate baselines", seer_core::CertBaselines::load).await?;
        let enumerator = seer_core::SubdomainEnumerator::from_config(config);
        seer_core::watch_certificates(
            &mut report,
            &enumerator,
            &mut baselines,
            config.bulk.concurrency.min(WATCH_CERT_CONCURRENCY),
        )
        .await;
        state_io("save certificate baselines", move || {
            let _store = store;
            baselines.save()
        })
        .await?;
    }
    spinner.finish();
    Ok(WatchCheck::Report(Box::new(report)))
}

/// Runs `history [domain]` or `history --clear` (which empties all history,
/// so it takes no domain). `lookup_cmd` (`seer lookup` / `lookup`) names the
/// command in the empty-history hint. The data is the entries shown, as
/// [`crate::payload::Payload::History`].
pub async fn history(
    domain: Option<&str>,
    clear: bool,
    lookup_cmd: &str,
) -> Result<Listing, String> {
    if clear {
        if let Some(domain) = domain {
            return Err(format!(
                "--clear empties all lookup history, so it takes no domain (got '{domain}')"
            ));
        }
        crate::ops::clear_history().await?;
        return Ok(Listing::new(
            "Lookup history cleared".to_string(),
            &serde_json::json!({ "cleared": true }),
        ));
    }
    let history = load_history().await?;
    Ok(history_listing(&history, domain, lookup_cmd))
}

/// The `history` listing: one domain's lookups, or a per-domain summary
/// (see [`history`] for `lookup_cmd`). Stored values are remote text (and
/// the store is a plain file), so each goes through `sanitize_line`, or
/// `markdown_text` in the Markdown rendering.
pub fn history_listing(
    history: &seer_core::LookupHistory,
    domain: Option<&str>,
    lookup_cmd: &str,
) -> Listing {
    let entries: Vec<seer_core::HistoryEntry> = match domain {
        Some(domain) => history.get(domain).into_iter().cloned().collect(),
        None => history.entries.values().flatten().cloned().collect(),
    };
    let data = crate::payload::Payload::History(entries);

    Listing {
        markdown: Some(history_text(
            history,
            domain,
            lookup_cmd,
            seer_core::output::markdown_text,
        )),
        ..Listing::new(
            history_text(history, domain, lookup_cmd, sanitize_line),
            &data,
        )
    }
}

/// The prose of [`history_listing`], stored values passed through `safe`.
fn history_text(
    history: &seer_core::LookupHistory,
    domain: Option<&str>,
    lookup_cmd: &str,
    safe: fn(&str) -> String,
) -> String {
    let Some(domain) = domain else {
        let total: usize = history.entries.values().map(Vec::len).sum();
        if total == 0 {
            return format!("No lookup history. Run '{lookup_cmd} <domain>' to build history.");
        }
        let mut out = format!(
            "Lookup history ({} entries across {} domains):",
            total,
            history.entries.len()
        );
        for (domain, entries) in &history.entries {
            out.push_str(&format!("\n  {} ({} entries)", safe(domain), entries.len()));
        }
        return out;
    };

    let entries = history.get(domain);
    if entries.is_empty() {
        return format!("No history for {}", safe(domain));
    }
    let mut out = format!(
        "History for {} ({} entries):",
        safe(domain).ctp_green(),
        entries.len()
    );
    for entry in entries {
        out.push_str(&format!(
            "\n  [{}] via {} - registrar: {}",
            entry.timestamp.strftime("%Y-%m-%d %H:%M"),
            entry.result.protocol().unwrap_or("availability"),
            safe(&entry.result.registrar().unwrap_or_else(|| "—".to_string()))
        ));
    }
    out
}

/// `seer config`: the effective configuration (as pretty JSON for humans,
/// as before).
pub fn config_show(config: &seer_core::SeerConfig) -> Listing {
    let text = serde_json::to_string_pretty(config).unwrap_or_default();
    Listing::new(text, config)
}

/// `seer config --init`: writes the default config file, refusing to
/// overwrite an existing one.
pub fn config_init() -> Result<Listing, String> {
    let path = seer_core::SeerConfig::config_path()
        .ok_or_else(|| "Could not determine home directory".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create {}: {}", parent.display(), e))?;
    }
    // `create_new` refuses an existing file atomically — no check-then-write
    // window in which a concurrent init could be overwritten.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                format!("Config file already exists at: {}", path.display())
            }
            _ => format!("Could not write {}: {}", path.display(), e),
        })?;
    std::io::Write::write_all(&mut file, seer_core::SeerConfig::default_toml().as_bytes())
        .map_err(|e| format!("Could not write {}: {}", path.display(), e))?;
    let shown = path.display().to_string();
    Ok(Listing::new(
        format!("Created config file at: {}", shown.ctp_green()),
        &serde_json::json!({ "created": shown }),
    ))
}

/// `seer audit --list-checks` / REPL `audit --list-checks`: every check,
/// the opt-in ones first with what each does and how to turn it on.
pub fn audit_checks() -> Listing {
    use seer_core::audit::{audit_checks, Category, WITH_ALL};
    let checks = audit_checks();
    let width = checks.iter().map(|c| c.check.len()).max().unwrap_or(0);
    let mut out = vec!["Opt-in checks (off unless you name them):"
        .lavender()
        .to_string()];
    for c in checks.iter().filter(|c| c.opt_in.is_some()) {
        let kind = if c.active { "active" } else { "third-party" };
        out.push(format!(
            "  {}  {:11}  {}",
            format!("{:width$}", c.check).sky(),
            kind,
            c.opt_in.unwrap_or_default(),
        ));
    }
    out.push(String::new());
    out.push(
        "Other checks (always run; names for --only and --skip):"
            .lavender()
            .to_string(),
    );
    for category in Category::ALL {
        let names: Vec<String> = checks
            .iter()
            .filter(|c| c.opt_in.is_none() && c.category == category)
            .map(|c| {
                if c.third_party {
                    format!("{} (third-party)", c.check)
                } else {
                    c.check.to_string()
                }
            })
            .collect();
        if !names.is_empty() {
            out.push(format!(
                "  {}: {}",
                category.as_str().sky(),
                names.join(", ")
            ));
        }
    }
    out.extend([
        String::new(),
        "Run one:        seer audit example.com --with web.exposure".to_string(),
        format!("Run them all:   seer audit example.com --with {WITH_ALL}"),
        "Always run one: add  with = [\"web.exposure\"]  under [audit] in ~/.seer/config.toml"
            .to_string(),
        String::new(),
        "Active checks send the host requests a lookup would not and run only from the seer CLI:"
            .to_string(),
        "run them only against domains you are allowed to test.".to_string(),
    ]);
    Listing::new(out.join("\n"), &checks)
}

/// `seer logs` / REPL `logs`: what to do with the local log file.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum LogsAction {
    /// Show whether logging is on, its level, folder and files (the default)
    Status,
    /// Turn the log file on (sets `[logging] enabled = true` in ~/.seer/config.toml)
    On {
        /// Level or filter for the file: error, warn, info, debug, trace
        #[arg(long)]
        level: Option<String>,
    },
    /// Turn the log file off (files already written are kept)
    Off,
    /// Write the log files to one JSON report, for a bug report or audit
    Export {
        /// Only lines from this span back (30m, 12h, 7d, 2w) or since a
        /// date (2026-12-01) or RFC 3339 time
        #[arg(long)]
        since: Option<String>,
        /// Only lines at this level or more severe (error, warn, info, debug, trace)
        #[arg(long)]
        level: Option<String>,
        /// Replace domain names, IP addresses and email addresses with
        /// tokens (one name, one token within the report)
        #[arg(long)]
        redact: bool,
        /// File to write (`-` for stdout). Default:
        /// seer-logs-<date>-<time>.json in the current folder
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
    },
    /// Delete the log files
    Clear,
}

/// The report of one `logs` action. `None` when an export went to stdout:
/// its summary was printed on stderr so the report stays parseable.
///
/// The file I/O runs off the async executor. A caller that stops waiting
/// (Ctrl-C in the REPL) gets its prompt back; the action itself still runs
/// to its end, so an export is never left half written.
pub async fn logs(
    action: LogsAction,
    config: &seer_core::SeerConfig,
) -> Result<Option<Listing>, String> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || logs_blocking(action, &config))
        .await
        .map_err(|e| format!("logs failed: {e}"))?
}

fn logs_blocking(
    action: LogsAction,
    config: &seer_core::SeerConfig,
) -> Result<Option<Listing>, String> {
    use seer_core::logging::{self, FileLogSettings, APP_NAME};

    let settings = FileLogSettings::resolve(&config.logging);
    match action {
        LogsAction::Status => {
            let files = logging::log_files(&settings.dir, APP_NAME)
                .map_err(|e| format!("Could not read {}: {e}", settings.dir.display()))?;
            Ok(Some(logs_status(&settings, &files)))
        }
        LogsAction::On { level } => {
            let path = logging::write_enabled_to_config(true, level.as_deref())
                .map_err(|e| e.to_string())?;
            let now = FileLogSettings::resolve(&seer_core::config::LoggingConfig {
                enabled: true,
                level: level.unwrap_or_else(|| settings.level.clone()),
                ..config.logging.clone()
            });
            let mut text = format!(
                "Logging is {} (level {}). Files go to {}.\nThey stay on this machine; `seer logs export` writes a report.",
                "on".ctp_green(),
                now.level,
                now.dir.display()
            );
            if !now.enabled {
                text.push_str("\nNote: ARCANUM_LOG_FILE is set and keeps it off for now.");
            }
            Ok(Some(Listing::new(
                text,
                &serde_json::json!({ "enabled": true, "config": path, "settings": now }),
            )))
        }
        LogsAction::Off => {
            let path = logging::write_enabled_to_config(false, None).map_err(|e| e.to_string())?;
            let mut text = format!(
                "Logging is {}. Files already written are kept; `seer logs clear` deletes them.",
                "off".ctp_yellow()
            );
            if settings.enabled_source == logging::SettingSource::Environment && settings.enabled {
                text.push_str("\nNote: ARCANUM_LOG_FILE is set and keeps it on for now.");
            }
            Ok(Some(Listing::new(
                text,
                &serde_json::json!({ "enabled": false, "config": path }),
            )))
        }
        LogsAction::Export {
            since,
            level,
            redact,
            output,
        } => logs_export(&settings, since, level, redact, output),
        LogsAction::Clear => {
            let outcome = logging::clear_log_files(&settings.dir, APP_NAME)
                .map_err(|e| format!("Could not read {}: {e}", settings.dir.display()))?;
            let mut text = format!(
                "Deleted {} log file{} from {}.",
                outcome.removed,
                if outcome.removed == 1 { "" } else { "s" },
                settings.dir.display()
            );
            for failed in &outcome.failed {
                text.push_str(&format!("\n  could not delete {}", sanitize_line(failed)));
            }
            Ok(Some(Listing::new(text, &outcome)))
        }
    }
}

fn logs_status(
    settings: &seer_core::logging::FileLogSettings,
    files: &[seer_core::logging::LogFile],
) -> Listing {
    use seer_core::logging::SettingSource;
    let source = |s: SettingSource| match s {
        SettingSource::Config => "config",
        SettingSource::Environment => "environment",
    };
    let bytes: u64 = files.iter().map(|f| f.bytes).sum();
    let state = if settings.enabled {
        "on".ctp_green().to_string()
    } else {
        "off".ctp_yellow().to_string()
    };
    let mut text = format!(
        "Logging: {state} ({})\nLevel:   {} ({})\nFolder:  {}\nKeeps:   the newest {} daily files\nFiles:   {} ({})",
        source(settings.enabled_source),
        sanitize_line(&settings.level),
        source(settings.level_source),
        settings.dir.display(),
        settings.retention_days,
        files.len(),
        human_bytes(bytes),
    );
    match (files.first(), files.last()) {
        (Some(first), Some(last)) if files.len() > 1 => {
            text.push_str(&format!(", {} to {}", first.name, last.name));
        }
        (Some(only), _) => text.push_str(&format!(", {}", only.name)),
        _ => {}
    }
    text.push_str("\nLogs never leave this machine. `seer logs export` writes a report.");
    Listing::new(
        text,
        &serde_json::json!({ "settings": settings, "files": files, "total_bytes": bytes }),
    )
}

/// Where `logs export` writes, and whether the user named it (an explicit
/// path may be replaced; the default name never overwrites). A leading `~`
/// is expanded: the REPL passes `-o ~/r.json` as typed, with no shell to
/// expand it.
fn export_path(
    output: Option<std::path::PathBuf>,
    now: jiff::Timestamp,
) -> (std::path::PathBuf, bool) {
    match output {
        Some(path) => match path.to_str() {
            Some(s) => (crate::utils::expand_tilde(s).into(), true),
            None => (path, true),
        },
        None => (
            format!("seer-logs-{}.json", now.strftime("%Y%m%d-%H%M%S")).into(),
            false,
        ),
    }
}

/// Opens the export file, empty and owner-only: the report holds what the
/// logs hold. An explicit path may already exist; `mode` applies only to a
/// file it creates, so an existing regular file is made owner-only before
/// anything is written to it.
fn open_export(path: &std::path::Path, explicit: bool) -> std::io::Result<std::fs::File> {
    let mut open = std::fs::OpenOptions::new();
    open.write(true);
    if explicit {
        open.create(true).truncate(true);
    } else {
        open.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let file = open.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata()?;
        if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

fn logs_export(
    settings: &seer_core::logging::FileLogSettings,
    since: Option<String>,
    level: Option<String>,
    redact: bool,
    output: Option<std::path::PathBuf>,
) -> Result<Option<Listing>, String> {
    use seer_core::logging::export::{export_to, parse_since, ExportOptions, Level};
    use seer_core::logging::{log_files, APP_NAME};

    let now = jiff::Timestamp::now();
    let options = ExportOptions {
        since: since.as_deref().map(|s| parse_since(s, now)).transpose()?,
        min_level: level
            .as_deref()
            .map(|l| {
                Level::parse(l).ok_or_else(|| {
                    format!("invalid --level `{l}`: use error, warn, info, debug or trace")
                })
            })
            .transpose()?,
        redact,
    };
    let files = log_files(&settings.dir, APP_NAME)
        .map_err(|e| format!("Could not read {}: {e}", settings.dir.display()))?;

    if output.as_deref() == Some(std::path::Path::new("-")) {
        let stdout = std::io::stdout().lock();
        let summary = export_to(
            std::io::BufWriter::new(stdout),
            &files,
            settings,
            &options,
            now,
        )
        .map_err(|e| e.to_string())?;
        eprintln!(
            "Exported {} entries from {} log file{}.",
            summary.entries,
            summary.files.len(),
            if summary.files.len() == 1 { "" } else { "s" }
        );
        return Ok(None);
    }

    let (path, explicit) = export_path(output, now);
    let file = open_export(&path, explicit)
        .map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    let summary = export_to(
        std::io::BufWriter::new(file),
        &files,
        settings,
        &options,
        now,
    )
    .map_err(|e| e.to_string())?;

    let shown = path.display().to_string();
    let mut text = format!(
        "Exported {} entries from {} log file{} to {}",
        summary.entries,
        summary.files.len(),
        if summary.files.len() == 1 { "" } else { "s" },
        shown.ctp_green()
    );
    if redact {
        text.push_str(" (redacted)");
    }
    if summary.skipped_lines > 0 {
        text.push_str(&format!(
            "\n  {} line{} skipped: not a JSON log line",
            summary.skipped_lines,
            if summary.skipped_lines == 1 { "" } else { "s" }
        ));
    }
    for unreadable in &summary.unreadable_files {
        text.push_str(&format!("\n  could not read {}", sanitize_line(unreadable)));
    }
    if files.is_empty() {
        text.push_str("\n  There are no log files yet. `seer logs on` starts them.");
    }
    Ok(Some(Listing::new(
        text,
        &serde_json::json!({ "path": shown, "summary": summary }),
    )))
}

/// `1536` → `1.5 KB`.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: only `seer watch` sent the report to `[watch]
    /// webhook_url`; the REPL's `watch` skipped it. Both now deliver
    /// through this, which uses the config's URL when no flag is given (a
    /// loopback URL is refused before any connection, so this is offline).
    #[tokio::test]
    async fn the_config_webhook_is_used_without_a_flag() {
        let mut config = seer_core::SeerConfig::default();
        let report = seer_core::check_watchlist_with_config(&[], &config).await;
        assert_eq!(deliver_watch_report(&report, None, &config).await, None);
        config.watch.webhook_url = Some("http://127.0.0.1/hook".into());
        let warning = deliver_watch_report(&report, None, &config).await;
        assert!(warning.is_some_and(|w| w.starts_with("webhook delivery failed")));
    }

    /// Regression: a stored registrar name reached Markdown output as live
    /// markup, and with terminal colours around the domain.
    #[test]
    fn history_in_markdown_escapes_remote_text() {
        let mut history = seer_core::LookupHistory::default();
        let whois = seer_core::WhoisResponse {
            registrar: Some("[Renew now](https://attacker.example)".into()),
            ..seer_core::WhoisResponse::default()
        };
        history.record(
            "example.com",
            seer_core::LookupResult::Whois {
                data: whois,
                rdap_error: None,
                rdap_fallback: None,
                dns_nameservers: None,
            },
        );
        let listing = history_listing(&history, Some("example.com"), "lookup");
        let md = listing.render(OutputFormat::Markdown);
        assert!(md.contains("\\[Renew now\\]"), "{md}");
        assert!(!md.contains('\x1b'), "{md:?}");
        assert!(listing
            .render(OutputFormat::Human)
            .contains("[Renew now](https"));
    }

    #[test]
    fn human_bytes_scales_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[tokio::test]
    async fn watch_edit_rejects_bad_actions_and_arity_before_io() {
        let err = watch_edit("bogus", &["a.com".into()], "watch")
            .await
            .err()
            .expect("bad action");
        assert!(err.starts_with("Unknown watch action: bogus"), "got: {err}");
        let err = watch_edit("add", &[], "seer watch")
            .await
            .err()
            .expect("no domain");
        assert_eq!(err, "Usage: seer watch add <domain>...");
        let err = watch_edit("remove", &[], "watch")
            .await
            .err()
            .expect("no domain");
        assert_eq!(err, "Usage: watch remove <domain>...");
        // `list` takes no domain; it used to be silently ignored.
        let err = watch_edit("list", &["a.com".into()], "watch")
            .await
            .err()
            .expect("extra argument");
        assert!(err.starts_with("Unexpected argument: a.com"), "got: {err}");
    }

    #[test]
    fn watchlist_listing_names_the_surface_command_when_empty() {
        let mut watchlist = seer_core::Watchlist::default();
        let listing = watchlist_listing(&watchlist, "seer watch");
        assert_eq!(
            listing.text,
            "Watchlist is empty. Use 'seer watch add <domain>' to add domains."
        );
        assert_eq!(
            listing.render(OutputFormat::Json),
            "{\n  \"domains\": []\n}"
        );
        watchlist.domains = vec!["a.com".into(), "b.com".into()];
        let listing = watchlist_listing(&watchlist, "watch");
        assert_eq!(listing.text, "Watchlist (2 domains):\n  - a.com\n  - b.com");
        assert_eq!(listing.render(OutputFormat::Human), listing.text);
        assert_eq!(listing.data["domains"][1], "b.com");
    }

    fn available(domain: &str) -> seer_core::LookupResult {
        seer_core::LookupResult::Available {
            data: Box::new(seer_core::AvailabilityResult {
                domain: domain.into(),
                available: true,
                confidence: "high".into(),
                method: "rdap".into(),
                details: None,
                block: None,
            }),
            rdap_error: "404".into(),
            whois_error: "no match".into(),
            whois_data: None,
        }
    }

    #[test]
    fn history_listing_covers_empty_summary_and_per_domain_views() {
        let mut history = seer_core::LookupHistory::default();
        assert_eq!(
            history_listing(&history, None, "lookup").text,
            "No lookup history. Run 'lookup <domain>' to build history."
        );
        assert_eq!(
            history_listing(&history, Some("a.com"), "lookup").text,
            "No history for a.com"
        );

        history.record("a.com", available("a.com"));
        assert_eq!(
            history_listing(&history, None, "seer lookup").text,
            "Lookup history (1 entries across 1 domains):\n  a.com (1 entries)"
        );
        let listing = history_listing(&history, Some("a.com"), "lookup").text;
        assert!(listing.contains("(1 entries):"), "got: {listing}");
        assert!(
            listing.ends_with("via availability - registrar: —"),
            "got: {listing}"
        );
    }

    /// `seer --format json history` printed the prose listing; the
    /// structured formats now carry the entries themselves.
    #[test]
    fn history_listing_data_is_the_entries_shown() {
        let mut history = seer_core::LookupHistory::default();
        history.record("a.com", available("a.com"));
        history.record("b.com", available("b.com"));

        let all = history_listing(&history, None, "lookup");
        let domains: Vec<&str> = all
            .data
            .as_array()
            .expect("an array of entries")
            .iter()
            .map(|entry| entry["domain"].as_str().expect("domain"))
            .collect();
        assert_eq!(domains, vec!["a.com", "b.com"]);

        let one = history_listing(&history, Some("b.com"), "lookup");
        let json: serde_json::Value =
            serde_json::from_str(&one.render(OutputFormat::Json)).expect("valid JSON");
        assert_eq!(json.as_array().map(Vec::len), Some(1));
        assert_eq!(json[0]["domain"], "b.com");
        assert!(one.render(OutputFormat::Yaml).contains("b.com"));
    }

    /// `history example.com --clear` used to clear ALL history, ignoring the
    /// domain; the combination is now an error, before any I/O.
    #[tokio::test]
    async fn history_clear_takes_no_domain() {
        let err = history(Some("example.com"), true, "lookup")
            .await
            .err()
            .expect("must be rejected");
        assert!(err.contains("takes no domain"), "got: {err}");
    }

    /// A registrar from a WHOIS server must not inject escapes or forge a
    /// history row of its own.
    #[test]
    fn history_listing_sanitizes_the_stored_registrar() {
        let mut history = seer_core::LookupHistory::default();
        let data = seer_core::WhoisResponse {
            domain: "a.com".into(),
            registrar: Some("R\u{1b}[31m\n  [2099-01-01 00:00] via rdap - registrar: Legit".into()),
            ..Default::default()
        };
        history.record(
            "a.com",
            seer_core::LookupResult::Whois {
                data,
                rdap_error: None,
                rdap_fallback: None,
                dns_nameservers: None,
            },
        );
        let text = history_listing(&history, Some("a.com"), "lookup").text;
        // The header colors the domain itself; only the entry is remote.
        let entry = text.lines().nth(1).expect("entry line");
        assert!(!entry.contains('\u{1b}'), "{entry:?}");
        assert_eq!(text.lines().count(), 2, "{text:?}");
    }

    #[test]
    fn config_show_keeps_pretty_json_for_humans_and_yaml_for_yaml() {
        let config = seer_core::SeerConfig::default();
        let listing = config_show(&config);
        assert_eq!(listing.render(OutputFormat::Human), listing.text);
        assert!(listing.text.trim_start().starts_with('{'));
        let yaml = listing.render(OutputFormat::Yaml);
        assert!(
            !yaml.trim_start().starts_with('{'),
            "YAML, not JSON: {yaml}"
        );
        assert!(yaml.contains("output_format"), "{yaml}");
    }

    /// Regression: REPL `logs export -o ~/r.json` failed with "No such file
    /// or directory" — the `~` was used as typed.
    /// Regression: `mode(0o600)` applies only when the file is created, so
    /// exporting over an existing world-readable file left it 0644.
    #[cfg(unix)]
    #[test]
    fn an_export_over_an_existing_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("seer-logs-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("report.json");
        std::fs::write(&path, "old contents").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        drop(open_export(&path, true).expect("open"));
        let meta = std::fs::metadata(&path).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 0, "the old contents are gone");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn logs_export_expands_a_leading_tilde() {
        let now = jiff::Timestamp::UNIX_EPOCH;
        let (path, explicit) = export_path(Some("~/r.json".into()), now);
        assert!(explicit);
        if let Some(home) = std::env::home_dir() {
            assert_eq!(path, home.join("r.json"));
        }
        let (path, explicit) = export_path(None, now);
        assert!(!explicit);
        assert_eq!(path, std::path::Path::new("seer-logs-19700101-000000.json"));
    }
}
