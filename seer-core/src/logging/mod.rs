//! Logging for the seer CLI, REPL and TUI: the console sink, the opt-in
//! local log file, and the pieces `seer logs` is built from — the
//! settings in force ([`FileLogSettings`]), the files on disk
//! ([`log_files`], [`clear_log_files`]), the config edit behind
//! `seer logs on|off` ([`set_enabled_in_config`]) and the JSON report
//! ([`export`]).
//!
//! # Sinks
//!
//! - **Console** (always): stderr, or the progress-bar-aware writer the CLI
//!   passes. Level from `ARCANUM_LOG_LEVEL`, then `RUST_LOG`, then the
//!   caller's default (`error` for the CLI); text, or JSON with
//!   `ARCANUM_LOG_FORMAT=json`.
//! - **File** (off by default): on with `[logging] enabled = true` in
//!   `~/.seer/config.toml`, or `ARCANUM_LOG_FILE=1` (which also turns it
//!   off with `0`). One file per day, `seer.log.YYYY-MM-DD`, in
//!   `~/.seer/logs` (`ARCANUM_LOG_DIR` overrides), always JSON lines so
//!   [`export`] can filter it. On Unix the directory is owner-only (0700)
//!   and the files there at startup 0600. A file the appender starts at
//!   the day's rollover gets the umask's mode: private only through the
//!   0700 directory, so an `ARCANUM_LOG_DIR` that already existed (left
//!   as it was) may expose it. Only the newest `retention_days` files are
//!   kept.
//!   It has its own level (`[logging] level`, overridden by the same
//!   variables as the console), so a `debug` file does not make the
//!   console chatty.
//! - **OTLP** (`otel` feature only): sends spans to `ARCANUM_OTEL_ENDPOINT`.
//!   It is the one sink that touches the network, needs both the compile
//!   feature and the variable, and is never turned on by the file switch.
//!   Release binaries are built without the feature.
//!
//! # Usage
//!
//! ```rust,no_run
//! let config = seer_core::SeerConfig::load();
//! let _guard =
//!     seer_core::logging::init_logging("seer", "error", std::io::stderr, &config.logging);
//! ```
//!
//! The returned guard **must** be kept alive for the lifetime of the process
//! so that the file appender can flush on exit.

pub mod export;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Serialize;
use tracing_subscriber::{
    fmt::{self, MakeWriter},
    layer::SubscriberExt,
    util::SubscriberInitExt,
    EnvFilter, Layer,
};

use crate::config::LoggingConfig;

static INITIALIZED: OnceLock<()> = OnceLock::new();

/// The app name the CLI logs under; its files are `seer.log.YYYY-MM-DD`.
pub const APP_NAME: &str = "seer";

/// Level the file falls back to when the configured one is not a valid
/// filter.
const FALLBACK_FILE_LEVEL: &str = "info";

/// Guard returned by [`init_logging`].
///
/// Holds the file appender worker guard (if file logging is enabled).
/// Drop this only when the process is about to exit.
pub struct LogGuard {
    _file_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
}

/// Where a log file setting in force came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    /// `[logging]` in `~/.seer/config.toml` (or its default).
    Config,
    /// An environment variable (`ARCANUM_LOG_FILE`, `ARCANUM_LOG_LEVEL`,
    /// `RUST_LOG`).
    Environment,
}

/// The log file settings in force: the `[logging]` section with the
/// environment's overrides applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileLogSettings {
    /// Whether log lines are written to a file.
    pub enabled: bool,
    /// Where `enabled` came from.
    pub enabled_source: SettingSource,
    /// The file's level or filter, already checked to be valid.
    pub level: String,
    /// Where `level` came from.
    pub level_source: SettingSource,
    /// Daily files kept (1–365).
    pub retention_days: u32,
    /// The log directory.
    pub dir: PathBuf,
}

impl FileLogSettings {
    /// The settings `config` and the process environment give.
    pub fn resolve(config: &LoggingConfig) -> Self {
        Self::resolve_with(config, |key| std::env::var(key).ok())
    }

    /// [`resolve`](Self::resolve) with the environment supplied, so tests
    /// need not touch the process's.
    fn resolve_with(config: &LoggingConfig, env: impl Fn(&str) -> Option<String>) -> Self {
        let switch = env("ARCANUM_LOG_FILE").map(|v| v.trim().to_ascii_lowercase());
        let (enabled, enabled_source) = match switch.as_deref() {
            Some("1" | "true" | "yes" | "on") => (true, SettingSource::Environment),
            Some("0" | "false" | "no" | "off") => (false, SettingSource::Environment),
            _ => (config.enabled, SettingSource::Config),
        };
        let from_env = ["ARCANUM_LOG_LEVEL", "RUST_LOG"]
            .iter()
            // An unusable filter is ignored, so the config's level (and its
            // source) is what `seer logs` reports and what is used.
            .find_map(|key| {
                env(key).filter(|v| !v.trim().is_empty() && EnvFilter::try_new(v).is_ok())
            });
        let (level, level_source) = match from_env {
            Some(level) => (level, SettingSource::Environment),
            None => (config.level.clone(), SettingSource::Config),
        };
        let level = if EnvFilter::try_new(&level).is_ok() {
            level
        } else {
            FALLBACK_FILE_LEVEL.to_string()
        };
        let dir = env("ARCANUM_LOG_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_log_dir);
        Self {
            enabled,
            enabled_source,
            level,
            level_source,
            retention_days: config.retention_days.clamp(1, 365),
            dir,
        }
    }
}

/// Wraps each writer a sink makes in [`crate::dnsbl::Redacting`], so the
/// Spamhaus key never reaches the console or the log file.
struct RedactWriters<M>(M);

impl<'a, M: MakeWriter<'a>> MakeWriter<'a> for RedactWriters<M> {
    type Writer = crate::dnsbl::Redacting<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        crate::dnsbl::Redacting(self.0.make_writer())
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        crate::dnsbl::Redacting(self.0.make_writer_for(meta))
    }
}

/// [`init_logging`] with the default `[logging]` section: a log file only
/// when `ARCANUM_LOG_FILE` asks for one.
pub fn init_logging_with_writer<W>(app_name: &str, default_level: &str, writer: W) -> LogGuard
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    init_logging(app_name, default_level, writer, &LoggingConfig::default())
}

/// Initialise the global tracing subscriber with a console writer
/// (`std::io::stderr`, or a progress-bar-aware writer as `seer-cli` uses)
/// and, when `config` or the environment turns it on, the local log file.
///
/// `default_level` is the console's level when neither `ARCANUM_LOG_LEVEL`
/// nor `RUST_LOG` is set. Typical values: `"error"` for CLIs, `"info"` for
/// servers.
pub fn init_logging<W>(
    app_name: &str,
    default_level: &str,
    writer: W,
    config: &LoggingConfig,
) -> LogGuard
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    // Guard against double-init (e.g. test harnesses).
    if INITIALIZED.set(()).is_err() {
        return LogGuard { _file_guard: None };
    }

    let settings = FileLogSettings::resolve(config);
    let json_console = read_env("ARCANUM_LOG_FORMAT", "text") == "json";

    // `tracing_appender::rolling::daily` panics ("initializing rolling file
    // appender failed") when the directory can't be created or written, which
    // took down every invocation — even `--help` — on a read-only home or an
    // unwritable ARCANUM_LOG_DIR. The builder reports that as an error
    // instead: warn once and carry on with console logging only.
    let file_appender = if settings.enabled {
        ensure_log_dir(&settings.dir, settings.dir == default_log_dir());
        // `max_log_files` prunes when the appender is built, so every run
        // — not only a long one that crosses midnight — enforces retention.
        let built = tracing_appender::rolling::RollingFileAppender::builder()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix(format!("{app_name}.log"))
            .max_log_files(settings.retention_days as usize)
            .build(&settings.dir);
        match built {
            Ok(appender) => {
                // Building created today's file; tighten it and any older ones.
                restrict_log_files(&settings.dir, app_name);
                Some(appender)
            }
            Err(e) => {
                eprintln!(
                    "warning: file logging disabled — cannot write to {}: {e}",
                    settings.dir.display()
                );
                None
            }
        }
    } else {
        None
    };

    // The file is always JSON lines, so `seer logs export` can read it back.
    let (file_layer, file_guard) = match file_appender {
        Some(file_appender) => {
            let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
            let layer = fmt::layer()
                .json()
                .with_writer(RedactWriters(non_blocking))
                .with_filter(EnvFilter::new(&settings.level))
                .boxed();
            (Some(layer), Some(guard))
        }
        None => (None, None),
    };

    let writer = RedactWriters(writer);
    let console_layer = if json_console {
        fmt::layer()
            .json()
            .with_writer(writer)
            .with_filter(build_env_filter(default_level))
            .boxed()
    } else {
        fmt::layer()
            .with_writer(writer)
            .with_filter(build_env_filter(default_level))
            .boxed()
    };

    // Build optional OpenTelemetry OTLP layer (boxed for type erasure).
    // Compiled out entirely when the `otel` feature is disabled. It gets the
    // console's level, as it did when one filter covered every sink. Its
    // span fields cannot be rewritten on the way out, so while a Spamhaus
    // key is set it drops hickory's records, which name each query (seer's
    // own name the query through `dnsbl::redact`).
    #[cfg(feature = "otel")]
    let otel_layer = build_otel_layer(app_name).map(|l| {
        let keyed = crate::dnsbl::key_in_use();
        l.with_filter(build_env_filter(default_level))
            .with_filter(tracing_subscriber::filter::filter_fn(move |meta| {
                !(keyed && meta.target().starts_with("hickory"))
            }))
            .boxed()
    });

    // Use try_init() — if another subscriber is already registered (e.g.,
    // when both seer-core and tome-core are linked into the same process),
    // this silently succeeds without panicking.
    let registry = tracing_subscriber::registry()
        .with(console_layer)
        .with(file_layer);

    #[cfg(feature = "otel")]
    let registry = registry.with(otel_layer);

    let _ = registry.try_init();

    LogGuard {
        _file_guard: file_guard,
    }
}

/// `~/.seer/logs`, beside the other `~/.seer` stores.
fn default_log_dir() -> PathBuf {
    std::env::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".seer")
        .join("logs")
}

/// One log file on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogFile {
    /// The full path.
    pub path: PathBuf,
    /// The file name (`seer.log.2026-12-10`).
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
}

/// The log files `app_name` wrote in `dir`, oldest first (the date in the
/// name sorts them). A missing directory is no files.
///
/// # Errors
///
/// The directory exists but cannot be read.
pub fn log_files(dir: &Path, app_name: &str) -> std::io::Result<Vec<LogFile>> {
    let prefix = format!("{app_name}.log");
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files: Vec<LogFile> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            // `seer.log` itself or `seer.log.<date>`; never `seer.logger`.
            let rest = name.strip_prefix(&prefix)?;
            if !(rest.is_empty() || rest.starts_with('.')) {
                return None;
            }
            // Never follow a symlink or read a directory.
            let meta = entry.metadata().ok()?;
            meta.is_file().then(|| LogFile {
                path: entry.path(),
                name,
                bytes: meta.len(),
            })
        })
        .collect();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

/// What [`clear_log_files`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClearOutcome {
    /// Files deleted.
    pub removed: usize,
    /// Files that could not be deleted, with the reason (on Windows, the
    /// file the running process is writing).
    pub failed: Vec<String>,
}

/// Deletes the log files `app_name` wrote in `dir`.
///
/// # Errors
///
/// The directory exists but cannot be read.
pub fn clear_log_files(dir: &Path, app_name: &str) -> std::io::Result<ClearOutcome> {
    let mut outcome = ClearOutcome::default();
    for file in log_files(dir, app_name)? {
        match std::fs::remove_file(&file.path) {
            Ok(()) => outcome.removed += 1,
            Err(e) => outcome.failed.push(format!("{}: {e}", file.name)),
        }
    }
    Ok(outcome)
}

/// Returns `config_text` (the content of `~/.seer/config.toml`, empty when
/// there is none) with `[logging] enabled` set, and `level` too when given,
/// keeping every other line — comments included — as it was.
///
/// # Errors
///
/// The file is not valid TOML, `level` is not a valid filter, or the
/// `logging` table is written in a form this edit does not touch (dotted
/// keys or an inline table) — the caller then asks for a hand edit rather
/// than risk the file.
pub fn set_enabled_in_config(
    config_text: &str,
    enabled: bool,
    level: Option<&str>,
) -> Result<String, String> {
    if let Some(level) = level {
        EnvFilter::try_new(level).map_err(|e| format!("invalid log level `{level}`: {e}"))?;
    }
    let table: toml::Table = config_text
        .parse()
        .map_err(|e| format!("the config file is not valid TOML: {e}"))?;

    let mut lines: Vec<String> = config_text.lines().map(str::to_string).collect();
    let is_header = |line: &str| {
        let line = line.trim();
        line.starts_with('[') && !line.starts_with("[[")
    };
    let is_logging_header = |line: &str| {
        let line = line.split('#').next().unwrap_or("").trim();
        line.strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
            .is_some_and(|name| name.trim() == "logging")
    };
    let mut assignments = vec![("enabled", enabled.to_string())];
    if let Some(level) = level {
        assignments.push(("level", toml_string(level)));
    }

    match lines.iter().position(|l| is_logging_header(l)) {
        Some(header) => {
            for (key, value) in assignments {
                // Found again for each key: an insert below moves it.
                let end = lines[header + 1..]
                    .iter()
                    .position(|l| is_header(l) || l.trim().starts_with("[["))
                    .map_or(lines.len(), |i| header + 1 + i);
                let existing = (header + 1..end).find(|&i| {
                    lines[i]
                        .split('=')
                        .next()
                        .is_some_and(|k| k.trim() == key && lines[i].contains('='))
                });
                match existing {
                    Some(i) => lines[i] = format!("{key} = {value}"),
                    None => lines.insert(header + 1, format!("{key} = {value}")),
                }
            }
        }
        None if table.contains_key("logging") => {
            return Err(
                "the config file sets `logging` in a form seer cannot edit safely; \
                 set `enabled` under a `[logging]` table by hand"
                    .to_string(),
            );
        }
        None => {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push("[logging]".to_string());
            for (key, value) in assignments {
                lines.push(format!("{key} = {value}"));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    // Never hand back a file that does not say what was asked.
    let check: crate::config::SeerConfig =
        toml::from_str(&out).map_err(|e| format!("the edit would break the config file: {e}"))?;
    if check.logging.enabled != enabled || level.is_some_and(|l| check.logging.level != l) {
        return Err("could not set `[logging]` in the config file; edit it by hand".to_string());
    }
    Ok(out)
}

/// Sets `[logging] enabled` (and `level` when given) in
/// `~/.seer/config.toml` through [`set_enabled_in_config`], creating the
/// file when there is none, and returns its path. The file is replaced
/// atomically and stays owner-only.
///
/// # Errors
///
/// No home directory, the file cannot be read or written, or
/// [`set_enabled_in_config`] refuses the edit.
pub fn write_enabled_to_config(
    enabled: bool,
    level: Option<&str>,
) -> crate::error::Result<PathBuf> {
    use crate::error::SeerError;
    let path = crate::config::SeerConfig::config_path()
        .ok_or_else(|| SeerError::ConfigError("cannot determine home directory".to_string()))?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(SeerError::ConfigError(format!(
                "cannot read {}: {e}",
                path.display()
            )))
        }
    };
    let edited = set_enabled_in_config(&text, enabled, level)
        .map_err(|e| SeerError::ConfigError(format!("{}: {e}", path.display())))?;
    crate::fsutil::write_atomic_owner_only(&path, &edited, "toml")?;
    Ok(path)
}

/// `value` as a TOML basic string.
fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

/// Creates the log directory (best-effort) and restricts it to owner-only
/// (0700) on Unix. Log files carry internal-IP diagnostic detail that is
/// deliberately kept out of client-facing errors (e.g. the SSRF guard's
/// resolved-IP debug lines), so the directory gets the same owner-only
/// treatment as `~/.seer` (see history.rs / watchlist.rs). Non-unix keeps
/// platform-default permissions.
///
/// A directory that already existed is tightened only when
/// `tighten_existing` is set (the default `~/.seer/logs`, which older
/// versions created with default permissions). An `ARCANUM_LOG_DIR` that
/// names an existing directory is left alone: it may be `/tmp` or a shared
/// folder. The files there at startup are still made 0600, but one created
/// at a later rollover gets the umask's mode (see the module doc).
fn ensure_log_dir(dir: &Path, tighten_existing: bool) {
    let existed = dir.is_dir();
    let _ = std::fs::create_dir_all(dir);
    #[cfg(unix)]
    if !existed || tighten_existing {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = (existed, tighten_existing);
}

/// Makes the log files owner-only (0600) on Unix, best-effort, once at
/// startup. The appender creates them with the process umask, also at
/// each later rollover (tracing-appender has no hook for it); the 0700
/// directory already shuts others out, this keeps a file copied elsewhere
/// private.
fn restrict_log_files(dir: &Path, app_name: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in log_files(dir, app_name).unwrap_or_default() {
            let _ = std::fs::set_permissions(&file.path, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, app_name);
}

// ---- internal helpers ----

fn build_env_filter(default_level: &str) -> EnvFilter {
    let level = read_env_chain(&["ARCANUM_LOG_LEVEL", "RUST_LOG"], default_level);
    EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new(default_level))
}

fn read_env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn read_env_chain(keys: &[&str], default: &str) -> String {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() {
                return val;
            }
        }
    }
    default.to_string()
}

/// Build the OpenTelemetry OTLP tracing layer if `ARCANUM_OTEL_ENDPOINT` is
/// set. Returns `None` (zero cost) when the env var is absent. Only compiled
/// when the `otel` feature is enabled.
#[cfg(feature = "otel")]
fn build_otel_layer<S>(
    service_name: &str,
) -> Option<tracing_opentelemetry::OpenTelemetryLayer<S, opentelemetry_sdk::trace::SdkTracer>>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::WithExportConfig as _;

    let endpoint = std::env::var("ARCANUM_OTEL_ENDPOINT").ok()?;
    if endpoint.is_empty() {
        return None;
    }

    // Build the OTLP exporter → tracer → layer.
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(&endpoint)
        .build()
        .ok()?;

    let tracer_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name(service_name.to_string())
                .build(),
        )
        .build();

    let tracer = tracer_provider.tracer(service_name.to_string());

    // Keep the provider alive — leaking is acceptable here because it lives
    // for the process lifetime and must not be dropped before shutdown.
    std::mem::forget(tracer_provider);

    Some(tracing_opentelemetry::layer().with_tracer(tracer))
}

#[cfg(test)]
mod tests {
    use super::build_env_filter;

    // Serialize env-var tests so parallel runs don't collide on the shared
    // process env.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_clean_env<F: FnOnce() -> R, R>(f: F) -> R {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let prev_arcanum = std::env::var("ARCANUM_LOG_LEVEL").ok();
        let prev_rust = std::env::var("RUST_LOG").ok();
        std::env::remove_var("ARCANUM_LOG_LEVEL");
        std::env::remove_var("RUST_LOG");
        let result = f();
        match prev_arcanum {
            Some(v) => std::env::set_var("ARCANUM_LOG_LEVEL", v),
            None => std::env::remove_var("ARCANUM_LOG_LEVEL"),
        }
        match prev_rust {
            Some(v) => std::env::set_var("RUST_LOG", v),
            None => std::env::remove_var("RUST_LOG"),
        }
        result
    }

    #[test]
    fn test_default_level_used_when_no_env_set() {
        with_clean_env(|| {
            let filter = build_env_filter("error");
            // EnvFilter's Display renders the directive set.
            assert_eq!(format!("{}", filter), "error");
        });
    }

    #[test]
    fn test_arcanum_log_level_overrides_default() {
        with_clean_env(|| {
            std::env::set_var("ARCANUM_LOG_LEVEL", "debug");
            let filter = build_env_filter("error");
            assert_eq!(format!("{}", filter), "debug");
        });
    }

    #[test]
    fn test_rust_log_overrides_default() {
        with_clean_env(|| {
            std::env::set_var("RUST_LOG", "info");
            let filter = build_env_filter("error");
            assert_eq!(format!("{}", filter), "info");
        });
    }

    #[test]
    fn test_arcanum_log_level_takes_precedence_over_rust_log() {
        with_clean_env(|| {
            std::env::set_var("ARCANUM_LOG_LEVEL", "warn");
            std::env::set_var("RUST_LOG", "trace");
            let filter = build_env_filter("error");
            assert_eq!(format!("{}", filter), "warn");
        });
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn test_ensure_log_dir_sets_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("seer-ensure-log-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Fresh directory must come out owner-only, override or not.
        super::ensure_log_dir(&dir, false);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "fresh log dir must be owner-only, got {:o}",
            mode & 0o777
        );

        // The default dir, pre-existing with loose permissions (created by an
        // older version with defaults), must be tightened.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::ensure_log_dir(&dir, true);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "pre-existing default log dir must be tightened to owner-only, got {:o}",
            mode & 0o777
        );

        // An existing ARCANUM_LOG_DIR (say /tmp, or a shared folder) must
        // keep its permissions: seer doesn't own it.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::ensure_log_dir(&dir, false);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "an existing override dir must be left as it is, got {:o}",
            mode & 0o777
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }

    #[test]
    fn file_logging_is_off_and_under_seer_by_default() {
        let s = super::FileLogSettings::resolve_with(&super::LoggingConfig::default(), env_of(&[]));
        assert!(!s.enabled);
        assert_eq!(s.enabled_source, super::SettingSource::Config);
        assert_eq!(s.level, "info");
        assert!(s.dir.ends_with(".seer/logs"), "{}", s.dir.display());
    }

    /// Regression: the inserted `enabled` moved the section's last line out
    /// of the searched range, so `level` was written twice.
    #[test]
    fn a_level_on_the_last_line_is_replaced_not_repeated() {
        for (text, want) in [
            (
                "[logging]\nlevel = \"info\"\n",
                "[logging]\nenabled = true\nlevel = \"debug\"\n",
            ),
            (
                "[logging]\nlevel = \"info\"\n[repl]\n",
                "[logging]\nenabled = true\nlevel = \"debug\"\n[repl]\n",
            ),
        ] {
            assert_eq!(
                crate::logging::set_enabled_in_config(text, true, Some("debug")).unwrap(),
                want
            );
        }
    }

    #[test]
    fn environment_overrides_the_config_both_ways() {
        let on = super::LoggingConfig {
            enabled: true,
            level: "debug".to_string(),
            retention_days: 500,
        };
        let s = super::FileLogSettings::resolve_with(&on, env_of(&[("ARCANUM_LOG_FILE", "0")]));
        assert!(!s.enabled);
        assert_eq!(s.enabled_source, super::SettingSource::Environment);
        assert_eq!((s.level.as_str(), s.retention_days), ("debug", 365));

        let s = super::FileLogSettings::resolve_with(
            &super::LoggingConfig::default(),
            env_of(&[
                ("ARCANUM_LOG_FILE", "YES"),
                ("ARCANUM_LOG_LEVEL", "warn"),
                ("RUST_LOG", "trace"),
                ("ARCANUM_LOG_DIR", "/tmp/elsewhere"),
            ]),
        );
        assert!(s.enabled);
        assert_eq!(s.level, "warn");
        assert_eq!(s.level_source, super::SettingSource::Environment);
        assert_eq!(s.dir, std::path::PathBuf::from("/tmp/elsewhere"));
    }

    #[test]
    fn an_invalid_file_level_falls_back_to_info() {
        let bad = super::LoggingConfig {
            level: "seer_core=loud".to_string(),
            ..super::LoggingConfig::default()
        };
        let s = super::FileLogSettings::resolve_with(&bad, env_of(&[]));
        assert_eq!(s.level, "info");

        // An invalid environment value is ignored: the config's level is
        // used, and named as the source.
        let debug = super::LoggingConfig {
            level: "debug".to_string(),
            ..super::LoggingConfig::default()
        };
        let s = super::FileLogSettings::resolve_with(
            &debug,
            env_of(&[("ARCANUM_LOG_LEVEL", "seer_core=loud")]),
        );
        assert_eq!(
            (s.level.as_str(), s.level_source),
            ("debug", super::SettingSource::Config)
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn log_files_lists_only_this_apps_files_oldest_first_and_clear_removes_them() {
        let dir = std::env::temp_dir().join(format!("seer-log-files-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            super::log_files(&dir, "seer").unwrap().is_empty(),
            "missing dir"
        );
        std::fs::create_dir_all(dir.join("seer.log.dir")).unwrap();
        for name in [
            "seer.log.2026-12-10",
            "seer.log.2026-12-09",
            "seer.logger",
            "tome.log.2026-12-10",
        ] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        let names: Vec<_> = super::log_files(&dir, "seer")
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, ["seer.log.2026-12-09", "seer.log.2026-12-10"]);

        let outcome = super::clear_log_files(&dir, "seer").unwrap();
        assert_eq!(outcome.removed, 2);
        assert!(outcome.failed.is_empty());
        assert!(super::log_files(&dir, "seer").unwrap().is_empty());
        assert!(
            dir.join("tome.log.2026-12-10").exists(),
            "another app's log is kept"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn turning_logging_on_and_off_keeps_the_rest_of_the_file() {
        use super::set_enabled_in_config as set;

        // No file yet: a minimal one.
        assert_eq!(set("", true, None).unwrap(), "[logging]\nenabled = true\n");

        // No section: appended, comments and other tables untouched.
        let file = "# my settings\noutput_format = \"json\"\n\n[timeouts]\ndns_secs = 3 # fast\n";
        let on = set(file, true, Some("debug")).unwrap();
        assert!(on.starts_with(file), "{on}");
        assert!(
            on.ends_with("[logging]\nenabled = true\nlevel = \"debug\"\n"),
            "{on}"
        );

        // Existing section: the line is rewritten in place, not duplicated.
        let off = set(&on, false, None).unwrap();
        assert_eq!(off.matches("enabled").count(), 1, "{off}");
        assert!(off.contains("enabled = false") && off.contains("level = \"debug\""));
        assert!(off.contains("dns_secs = 3 # fast"));

        // A section followed by another table: the key goes in the right one.
        let mid = "[logging]\nretention_days = 3\n\n[repl]\nbanner = \"off\"\n";
        let on = set(mid, true, None).unwrap();
        let parsed: crate::config::SeerConfig = toml::from_str(&on).unwrap();
        assert!(parsed.logging.enabled);
        assert_eq!(parsed.logging.retention_days, 3);
        assert_eq!(parsed.repl.banner, "off");

        // Forms the edit does not touch, and bad input, are refused.
        assert!(set("logging.enabled = false\n", true, None).is_err());
        assert!(set("logging = { enabled = false }\n", true, None).is_err());
        assert!(set("not = [valid", true, None).is_err());
        assert!(set("", true, Some("seer_core=loud")).is_err());
    }
}
