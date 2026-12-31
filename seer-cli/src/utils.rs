use std::path::Path;

/// RAII guard that enables crossterm raw mode on creation and disables it on
/// drop. The `follow` command (CLI and REPL) enables raw mode to capture an
/// Esc/Ctrl-C keypress; a panic during a live follow used to leave the
/// terminal stuck in raw mode, needing `reset` (issue #60). Drop covers a
/// panic that unwinds; shipped binaries build with `panic = "abort"`
/// (`[profile.dist]`), which skips Drop, so there the panic hook from
/// [`install_raw_mode_panic_hook`] restores the terminal instead.
///
/// Raw mode is only enabled when stdin is a terminal: the keys it exists to
/// catch are read from stdin, and crossterm would otherwise switch the
/// controlling terminal (`/dev/tty`) to raw mode — turning off its Ctrl-C
/// signal — with no key listener to notice the keypress, leaving the follow
/// uninterruptible. When raw mode is not enabled the guard is inert and its
/// drop is a no-op, so we never disable a mode we did not enable.
pub struct RawModeGuard {
    enabled: bool,
}

impl RawModeGuard {
    /// Enables raw mode when stdin is a terminal, returning a guard that
    /// restores cooked mode on drop.
    pub fn new() -> Self {
        use std::io::IsTerminal;
        Self::enable_if(std::io::stdin().is_terminal())
    }

    /// [`Self::new`] with the stdin check passed in: an inert guard unless
    /// `stdin_is_terminal`.
    fn enable_if(stdin_is_terminal: bool) -> Self {
        let enabled = stdin_is_terminal && crossterm::terminal::enable_raw_mode().is_ok();
        Self { enabled }
    }

    /// Whether raw mode was actually enabled (false when stdin is not a
    /// terminal, e.g. redirected in CI, or enabling it failed).
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl Default for RawModeGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.enabled {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

/// Installs a process-wide panic hook that leaves raw mode, then chains to
/// the previous hook (so the panic message prints on a cooked terminal).
/// Unlike [`RawModeGuard`]'s Drop, a hook also runs under `panic = "abort"`.
/// Leaving raw mode is harmless when it is off (a no-op on Unix), so `main`
/// installs this once, first thing; the TUI's own hook chains on top of it.
pub fn install_raw_mode_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::terminal::disable_raw_mode();
        previous(info);
    }));
}

/// Poll timeout for the follow key listener; also bounds how long
/// [`FollowKeyListener::stop`] waits for the thread to notice its stop flag.
const KEY_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// True for the keys that cancel a live `follow`: Esc, or Ctrl-C (which
/// arrives as a key event rather than SIGINT while raw mode is on).
pub fn is_follow_cancel_key(
    code: crossterm::event::KeyCode,
    modifiers: crossterm::event::KeyModifiers,
) -> bool {
    use crossterm::event::{KeyCode, KeyModifiers};
    match code {
        KeyCode::Esc => true,
        KeyCode::Char('c') => modifiers.contains(KeyModifiers::CONTROL),
        _ => false,
    }
}

/// The follow key listener's loop, generic over the key source so it can be
/// tested without a terminal. `next_key` blocks for at most one poll interval
/// and yields `Ok(Some(key))`, `Ok(None)` (nothing pressed), or `Err` (no
/// usable terminal). The loop ends when a cancel key is pressed (signalling
/// `cancel_tx`), when `stop` is set, when the follow's receiver is gone, or
/// on the first poll error — an erroring poll returns immediately, so
/// retrying it would spin a core at 100%.
pub fn run_follow_key_loop<F>(
    mut next_key: F,
    stop: &std::sync::atomic::AtomicBool,
    cancel_tx: &tokio::sync::watch::Sender<bool>,
) where
    F: FnMut() -> std::io::Result<
        Option<(crossterm::event::KeyCode, crossterm::event::KeyModifiers)>,
    >,
{
    use std::sync::atomic::Ordering;
    while !stop.load(Ordering::Relaxed) && !cancel_tx.is_closed() {
        match next_key() {
            Ok(Some((code, modifiers))) if is_follow_cancel_key(code, modifiers) => {
                let _ = cancel_tx.send(true);
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

/// Esc / Ctrl-C listener for the `follow` command (CLI and REPL).
///
/// crossterm's `event::poll` is a blocking call, so the loop runs on a
/// blocking-pool thread via `spawn_blocking` — running it inside
/// `tokio::spawn` pinned a runtime worker for the whole follow (starving DNS
/// queries and timers on a single-worker runtime), and `abort()` could not
/// interrupt it. A shared stop flag, checked every poll interval, is what
/// actually ends it.
pub struct FollowKeyListener {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl FollowKeyListener {
    /// Starts the listener, or returns `None` when raw mode is off — there
    /// is then no terminal on stdin to read keys from ([`RawModeGuard`] only
    /// enables it for one). Callers keep their SIGINT path, which is how
    /// such a follow is interrupted, so a missing listener only loses Esc.
    pub fn spawn(
        cancel_tx: tokio::sync::watch::Sender<bool>,
        raw_mode_enabled: bool,
    ) -> Option<Self> {
        if !raw_mode_enabled {
            return None;
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = tokio::task::spawn_blocking(move || {
            use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
            let next_key = || -> std::io::Result<Option<(KeyCode, KeyModifiers)>> {
                if event::poll(KEY_POLL_INTERVAL)? {
                    if let Event::Key(KeyEvent {
                        code, modifiers, ..
                    }) = event::read()?
                    {
                        return Ok(Some((code, modifiers)));
                    }
                }
                Ok(None)
            };
            run_follow_key_loop(next_key, &stop_flag, &cancel_tx);
        });
        Some(Self { stop, handle })
    }

    /// Signals the listener to stop and waits (at most one poll interval) for
    /// its thread to exit, so it can no longer consume keystrokes meant for
    /// whatever reads the terminal next (e.g. the REPL prompt).
    pub async fn stop(self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = self.handle.await;
    }
}

/// Writes `content` to `path` atomically: into a fresh sibling temp file,
/// then `rename`d over the destination (atomic on POSIX), so a crash or full
/// disk mid-write cannot leave the destination truncated.
///
/// The temp file is created with `create_new` (`O_EXCL`) under a per-call
/// unique name: a fixed name could be a pre-planted symlink the write would
/// follow, and two concurrent writers would truncate each other's bytes.
/// `rename` replaces a symlink at `path` itself rather than writing through
/// it. Unlike the owner-only `~/.seer` stores (core's `fsutil`), a new file
/// gets the default permissions, and a file it replaces keeps its own mode
/// (a `chmod 600` report stays 0600) — it is the user's own output.
pub fn atomic_write<P: AsRef<Path>>(path: P, content: &str) -> std::io::Result<()> {
    use std::io::Write;

    let path = path.as_ref();
    let (mut file, tmp_path) = create_sibling_temp(path)?;
    let mode = match std::fs::metadata(path) {
        // Only a differing mode is set: some mounts (FAT, FUSE) give every
        // file one mode and refuse a chmod.
        Ok(old) if file.metadata().map(|m| m.permissions()).ok() != Some(old.permissions()) => {
            file.set_permissions(old.permissions())
        }
        _ => Ok(()),
    };
    let written = mode
        .and_then(|()| file.write_all(content.as_bytes()))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp_path, path));
    if written.is_err() {
        // Best-effort cleanup so a failed write leaves no temp behind.
        let _ = std::fs::remove_file(&tmp_path);
    }
    written
}

/// Creates the uniquely named sibling temp file [`atomic_write`] publishes
/// from, returning it with its path.
fn create_sibling_temp(path: &Path) -> std::io::Result<(std::fs::File, std::path::PathBuf)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a file path: {}", path.display()),
        )
    })?;
    let seq = WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), seq));
    let tmp_path = path.with_file_name(tmp_name);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    Ok((file, tmp_path))
}

/// Checks that [`atomic_write`] could publish at `path`, by creating and
/// removing the temp file it would write: a missing or read-only directory
/// fails here, before the work whose output the file is for.
pub fn ensure_writable<P: AsRef<Path>>(path: P) -> std::io::Result<()> {
    let (file, tmp_path) = create_sibling_temp(path.as_ref())?;
    drop(file);
    std::fs::remove_file(tmp_path)
}

/// Remote or user text made safe for an error line on the terminal: each
/// line goes through `sanitize_line` (escape sequences and
/// control characters dropped). Line breaks are kept — an error's own
/// "Tip:" paragraph is deliberate layout.
pub fn sanitize_error(msg: &str) -> String {
    msg.lines()
        .map(seer_core::output::sanitize_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Maximum allowed size of a bulk input file, in bytes (1 MB).
pub const MAX_BULK_FILE_SIZE: u64 = 1024 * 1024;

/// Safely reads the contents of a bulk input file.
///
/// Guards against FIFOs, sockets, block/char devices, and directories by
/// requiring the path to point at a regular file. Also rejects files larger
/// than [`MAX_BULK_FILE_SIZE`] *before* attempting to read them, preventing
/// indefinite hangs on special files (e.g. paths created by `mkfifo`) that
/// would otherwise cause `read_to_string` to block forever.
pub fn read_bulk_input<P: AsRef<Path>>(path: P) -> Result<String, String> {
    let path = path.as_ref();
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat input file {}: {}", path.display(), e))?;

    if !metadata.is_file() {
        return Err(format!(
            "input path is not a regular file: {}",
            path.display()
        ));
    }

    if metadata.len() > MAX_BULK_FILE_SIZE {
        return Err(format!(
            "input file exceeds {} byte limit: {} bytes",
            MAX_BULK_FILE_SIZE,
            metadata.len()
        ));
    }

    std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read input file {}: {}", path.display(), e))
}

/// The most read of a file the user names (a domain list, a zone file, a
/// saved bundle or report): the largest any of its readers accepts.
pub const MAX_INPUT_FILE_SIZE: u64 = 20 * 1024 * 1024;

/// Reads `path` whole, or fails past `max` bytes having read no further: an
/// endless device or a huge file cannot exhaust memory. Any kind of file is
/// read, so shell process substitution (`<(...)`, a pipe) works.
pub fn read_capped<P: AsRef<Path>>(path: P, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("larger than the {max} byte limit"),
        ));
    }
    Ok(buf)
}

/// Reads a bulk domain list from `reader` (stdin for `bulk -`), enforcing the
/// same [`MAX_BULK_FILE_SIZE`] cap as [`read_bulk_input`]. Reads at most one
/// byte past the cap, so an endless or huge pipe can't exhaust memory.
pub fn read_bulk_stdin<R: std::io::Read>(reader: R) -> Result<String, String> {
    use std::io::Read;
    let mut buf = Vec::new();
    reader
        .take(MAX_BULK_FILE_SIZE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading domains from stdin: {e}"))?;
    if buf.len() as u64 > MAX_BULK_FILE_SIZE {
        return Err(format!(
            "input on stdin exceeds {} byte limit",
            MAX_BULK_FILE_SIZE
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("reading domains from stdin: {e}"))
}

/// A `takeover --host` value, normalized as the probe will use it. The CLI
/// and REPL both refuse one that is no host name: kept as given, a typo was
/// reported "inconclusive" and the command exited 0.
pub fn parse_takeover_host(host: &str) -> Result<String, String> {
    seer_core::validation::normalize_host(host).map_err(|e| e.to_string())
}

/// Expands a leading `~` or `~/...` in a path to the user's home directory.
///
/// Plain CWD-relative paths (`./foo`, `../foo`, `foo.txt`) and absolute paths
/// are returned unchanged. If `~` appears anywhere other than the start, or
/// `std::env::home_dir()` cannot determine a home, the input is returned as-is
/// and the filesystem call will surface the resulting error.
pub fn expand_tilde(s: &str) -> String {
    if s == "~" {
        if let Some(home) = std::env::home_dir() {
            return home.to_string_lossy().into_owned();
        }
        return s.to_string();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(mut home) = std::env::home_dir() {
            home.push(rest);
            return home.to_string_lossy().into_owned();
        }
    }
    s.to_string()
}

/// An interval of `secs` seconds as `45s`, `2m` or `2m 3s`. Takes the
/// effective seconds (`FollowConfig::interval_secs`), not the minutes the
/// user typed: the config rounds to the second and floors a looping follow
/// at 1s, and the banner must say what will actually happen.
pub fn format_interval(secs: u64) -> String {
    match (secs / 60, secs % 60) {
        (0, s) => format!("{s}s"),
        (m, 0) => format!("{m}m"),
        (m, s) => format!("{m}m {s}s"),
    }
}

/// Renders a machine-readable error payload for non-human formats so that
/// `--format json|yaml` (and the REPL's `set output json|yaml`) stays
/// parseable on the error path. Returns `None` for Human (callers render
/// colored prose). JSON is a subset of YAML, so the same `{"error": ...}`
/// document is valid for both.
pub fn machine_error(output_format: seer_core::output::OutputFormat, msg: &str) -> Option<String> {
    use seer_core::output::OutputFormat;
    match output_format {
        OutputFormat::Human => None,
        OutputFormat::Json | OutputFormat::Yaml => {
            Some(serde_json::json!({ "error": msg }).to_string())
        }
        OutputFormat::Markdown => {
            let lines: Vec<String> = msg.lines().map(seer_core::output::markdown_text).collect();
            Some(format!("**Error:** {}", lines.join("\n")))
        }
    }
}

/// Process exit code for a completed bulk run. Zero successes over a
/// non-empty batch means the run as a whole failed (network down, every
/// domain malformed) and scripted callers must see a non-zero exit; partial
/// failures keep exit 0 because per-row status is already in the output.
pub fn bulk_exit_code(success_count: usize, total: usize) -> i32 {
    if total > 0 && success_count == 0 {
        1
    } else {
        0
    }
}

/// Midnight UTC on a calendar date, for fixtures.
#[cfg(test)]
pub(crate) fn utc_midnight(year: i16, month: i8, day: i8) -> jiff::Timestamp {
    jiff::tz::Offset::UTC
        .to_timestamp(jiff::civil::date(year, month, day).at(0, 0, 0, 0))
        .expect("fixture date is in range")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn raw_mode_guard_constructs_and_drops_without_panic() {
        // In a non-TTY test environment enable_raw_mode() fails, so the guard
        // is inert; constructing and dropping it must be safe either way, and
        // Drop must never disable a mode that was never enabled (issue #60).
        let guard = RawModeGuard::new();
        drop(guard); // must not panic
    }

    /// With stdin redirected, raw mode used to be enabled on the controlling
    /// terminal anyway (Ctrl-C no longer a signal) while the key listener
    /// stayed off, so nothing could interrupt a follow. A non-terminal stdin
    /// must leave raw mode off, and so the listener unstarted.
    #[test]
    fn raw_mode_stays_off_when_stdin_is_not_a_terminal() {
        let guard = RawModeGuard::enable_if(false);
        assert!(!guard.is_enabled());
        let (tx, _rx) = tokio::sync::watch::channel(false);
        assert!(FollowKeyListener::spawn(tx, guard.is_enabled()).is_none());
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "seer-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Regression: the follow banner formatted the typed minutes (truncating)
    /// while the run used the rounded, floored seconds: `follow x 5 0` said
    /// "0s interval" and ran 1s apart.
    #[test]
    fn the_interval_shown_is_the_one_the_follow_runs_at() {
        let shown = |iterations, minutes| {
            format_interval(
                seer_core::FollowConfig::new(iterations, minutes)
                    .unwrap()
                    .interval_secs,
            )
        };
        assert_eq!(shown(5, 0.0), "1s");
        assert_eq!(shown(1, 0.0), "0s");
        assert_eq!(shown(5, 0.025), "2s");
        assert_eq!(shown(5, 0.5), "30s");
        assert_eq!(shown(5, 1.0), "1m");
        assert_eq!(shown(5, 2.05), "2m 3s");
    }

    /// Regression: bulk found an unwritable CSV path only after the run.
    #[test]
    fn ensure_writable_fails_for_a_missing_directory_and_leaves_nothing() {
        let dir = scratch_dir("writable");
        ensure_writable(dir.join("out.csv")).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert!(ensure_writable(dir.join("missing").join("out.csv")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression: error lines reached the terminal (and Markdown) raw.
    #[test]
    fn error_text_is_sanitized_per_line() {
        let msg = "Invalid domain name: ab\x1b]0;owned\x07cd.com\n\nTip: try\x1b[2J this";
        assert_eq!(
            sanitize_error(msg),
            "Invalid domain name: abcd.com\n\nTip: try this"
        );
        let md = machine_error(seer_core::output::OutputFormat::Markdown, msg).unwrap();
        assert!(!md.contains('\x1b'), "{md:?}");
        let link = machine_error(
            seer_core::output::OutputFormat::Markdown,
            "refused: [sign in](https://attacker.example)",
        )
        .unwrap();
        assert!(link.contains("\\[sign in\\]"), "{link}");
        // JSON carries the text escaped, unchanged.
        let json = machine_error(seer_core::output::OutputFormat::Json, msg).unwrap();
        assert!(json.contains("\\u001b"), "{json}");
    }

    /// Regression: these files were read whole, whatever their size.
    #[test]
    fn a_named_file_is_read_up_to_its_cap() {
        let path = std::env::temp_dir().join(format!("seer-read-capped-{}", std::process::id()));
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_capped(&path, 5).unwrap(), b"12345");
        assert!(read_capped(&path, 4).is_err());
        std::fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        assert!(read_capped("/dev/zero", 1024).is_err());
    }

    #[test]
    fn atomic_write_replaces_the_file_and_leaves_no_temp() {
        let dir = scratch_dir("atomic");
        let out = dir.join("out.csv");
        atomic_write(&out, "first\n").unwrap();
        atomic_write(&out, "second\n").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "second\n");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("out.csv")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression: replacing a `chmod 600` file left it at the umask's 0644.
    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_a_replaced_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("atomic-mode");
        let out = dir.join("out.csv");
        std::fs::write(&out, "old\n").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
        atomic_write(&out, "new\n").unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "new\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The temp name used to be a fixed `<out>.tmp`; a symlink planted there
    /// redirected the write to wherever it pointed.
    #[cfg(unix)]
    #[test]
    fn atomic_write_never_writes_through_a_planted_temp_symlink() {
        let dir = scratch_dir("atomic-link");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("out.csv.tmp")).unwrap();
        atomic_write(dir.join("out.csv"), "rows\n").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(
            std::fs::read_to_string(dir.join("out.csv")).unwrap(),
            "rows\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn raw_mode_panic_hook_chains_to_previous_hook() {
        // The marker payload tells this panic apart from any other test's
        // panicking concurrently; those still reach the harness's hook.
        struct Marker;
        static CHAINED: AtomicBool = AtomicBool::new(false);

        let original = std::sync::Arc::new(std::panic::take_hook());
        let forward = std::sync::Arc::clone(&original);
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().is::<Marker>() {
                CHAINED.store(true, Ordering::SeqCst);
            } else {
                forward(info);
            }
        }));
        install_raw_mode_panic_hook();
        let caught = std::panic::catch_unwind(|| std::panic::panic_any(Marker));
        // Restore the harness's hook before asserting.
        std::panic::set_hook(Box::new(move |info| original(info)));

        assert!(caught.is_err());
        assert!(
            CHAINED.load(Ordering::SeqCst),
            "the raw-mode hook must chain to the hook installed before it"
        );
    }

    #[test]
    fn expand_tilde_returns_home_for_lone_tilde() {
        let home = std::env::home_dir().expect("home dir for test");
        assert_eq!(expand_tilde("~"), home.to_string_lossy());
    }

    #[test]
    fn expand_tilde_joins_relative_under_home() {
        let home = std::env::home_dir().expect("home dir for test");
        let got = expand_tilde("~/Projects/foo/bar.txt");
        let want = home
            .join("Projects/foo/bar.txt")
            .to_string_lossy()
            .into_owned();
        assert_eq!(got, want);
    }

    #[test]
    fn expand_tilde_leaves_other_paths_unchanged() {
        // CWD-relative and absolute paths must not be rewritten.
        for p in [
            "domains.txt",
            "./domains.txt",
            "../domains.txt",
            "/etc/hosts",
            // `~` mid-path must NOT trigger expansion — only a leading `~/` or
            // a bare `~`. Filenames legitimately containing `~` (rare but
            // possible) would otherwise break.
            "foo~bar.txt",
            "/tmp/~something",
        ] {
            assert_eq!(expand_tilde(p), p, "input {p:?} should be unchanged");
        }
    }

    #[test]
    fn read_bulk_input_rejects_directory() {
        // A directory is a readable filesystem entry but not a regular file;
        // the metadata guard must reject it so we don't hit `read_to_string`
        // on something that is not a plain file.
        let dir = std::env::temp_dir();
        let md = std::fs::metadata(&dir).expect("temp dir should exist");
        assert!(!md.is_file(), "temp dir should not be a regular file");

        let err = read_bulk_input(&dir).expect_err("directory must be rejected");
        assert!(
            err.contains("not a regular file"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn read_bulk_input_rejects_missing_path() {
        let missing = std::env::temp_dir().join("seer-bulk-input-does-not-exist-xyzzy");
        // Best-effort cleanup in case a stray entry exists.
        let _ = std::fs::remove_file(&missing);

        let err = read_bulk_input(&missing).expect_err("missing path must error");
        assert!(
            err.contains("cannot stat"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn read_bulk_input_reads_regular_file() {
        let path = std::env::temp_dir().join("seer-bulk-input-regular-file.txt");
        std::fs::write(&path, "example.com\n").expect("write temp file");

        let content = read_bulk_input(&path).expect("regular file should be readable");
        assert_eq!(content, "example.com\n");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn read_bulk_stdin_accepts_input_under_the_cap() {
        let got = read_bulk_stdin(std::io::Cursor::new(b"a.com\nb.com\n".to_vec()))
            .expect("small input is accepted");
        assert_eq!(got, "a.com\nb.com\n");
    }

    #[test]
    fn read_bulk_stdin_rejects_input_over_the_cap() {
        // `bulk -` previously read stdin unbounded while the file path was
        // capped at MAX_BULK_FILE_SIZE; both must enforce the same limit.
        let at_cap = vec![b'a'; MAX_BULK_FILE_SIZE as usize];
        assert!(read_bulk_stdin(std::io::Cursor::new(at_cap)).is_ok());

        let over_cap = vec![b'a'; MAX_BULK_FILE_SIZE as usize + 1];
        let err = read_bulk_stdin(std::io::Cursor::new(over_cap)).expect_err("must reject");
        assert!(err.contains("byte limit"), "got: {err}");
    }

    #[test]
    fn follow_key_listener_is_not_started_without_raw_mode() {
        // With no usable terminal the listener must not run at all: crossterm
        // polling then errors immediately, which previously spun a core.
        let (tx, _rx) = tokio::sync::watch::channel(false);
        assert!(FollowKeyListener::spawn(tx, false).is_none());
    }

    #[test]
    fn follow_cancel_keys_are_esc_and_ctrl_c_only() {
        use crossterm::event::{KeyCode, KeyModifiers};
        assert!(is_follow_cancel_key(KeyCode::Esc, KeyModifiers::NONE));
        assert!(is_follow_cancel_key(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL
        ));
        assert!(!is_follow_cancel_key(
            KeyCode::Char('c'),
            KeyModifiers::NONE
        ));
        assert!(!is_follow_cancel_key(KeyCode::Enter, KeyModifiers::NONE));
    }

    #[test]
    fn follow_key_loop_exits_on_poll_error_without_cancelling() {
        // No TTY: `event::poll` errors. The loop must stop instead of
        // spinning, and must not cancel the follow on the user's behalf.
        let (tx, rx) = tokio::sync::watch::channel(false);
        let stop = AtomicBool::new(false);
        let mut polls = 0;
        run_follow_key_loop(
            || {
                polls += 1;
                Err(std::io::Error::other("not a tty"))
            },
            &stop,
            &tx,
        );
        assert_eq!(polls, 1, "must stop after the first poll error");
        assert!(!*rx.borrow());
    }

    #[test]
    fn follow_key_loop_cancels_on_esc() {
        use crossterm::event::{KeyCode, KeyModifiers};
        let (tx, rx) = tokio::sync::watch::channel(false);
        let stop = AtomicBool::new(false);
        let mut keys = vec![
            Ok(Some((KeyCode::Esc, KeyModifiers::NONE))),
            Ok(Some((KeyCode::Char('x'), KeyModifiers::NONE))),
            Ok(None),
        ];
        run_follow_key_loop(|| keys.pop().expect("loop ends at Esc"), &stop, &tx);
        assert!(*rx.borrow(), "Esc must cancel the follow");
    }

    #[test]
    fn follow_key_loop_honors_stop_flag() {
        // The follow finished: the stop flag must end the loop even though no
        // key was ever pressed (the old tokio task could not be stopped).
        let (tx, rx) = tokio::sync::watch::channel(false);
        let stop = AtomicBool::new(false);
        let mut polls = 0;
        run_follow_key_loop(
            || {
                polls += 1;
                if polls == 3 {
                    stop.store(true, Ordering::Relaxed);
                }
                Ok(None)
            },
            &stop,
            &tx,
        );
        assert_eq!(polls, 3);
        assert!(!*rx.borrow());
    }

    #[test]
    fn json_error_is_parseable_and_carries_message() {
        use seer_core::output::OutputFormat;
        let s = machine_error(OutputFormat::Json, "lookup failed: boom").unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).expect("valid JSON on error path");
        assert_eq!(v["error"], "lookup failed: boom");
    }

    #[test]
    fn yaml_error_is_structured_json_subset() {
        use seer_core::output::OutputFormat;
        // JSON is a valid YAML document; assert it parses and carries the message.
        let s = machine_error(OutputFormat::Yaml, "boom").unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["error"], "boom");
    }

    #[test]
    fn human_error_has_no_machine_payload() {
        use seer_core::output::OutputFormat;
        assert!(machine_error(OutputFormat::Human, "boom").is_none());
    }

    #[test]
    fn markdown_error_is_rendered() {
        use seer_core::output::OutputFormat;
        assert_eq!(
            machine_error(OutputFormat::Markdown, "boom").unwrap(),
            "**Error:** boom"
        );
    }

    #[test]
    fn bulk_exit_code_signals_total_failure_only() {
        // `seer bulk` exited 0 even when every domain failed (network down,
        // malformed list), giving scripted callers a false green
        // (2026-07-11 review). All-fail → 1; partial failure stays 0 since
        // per-row status lives in the CSV/JSON output.
        assert_eq!(bulk_exit_code(0, 5), 1, "all failed");
        assert_eq!(bulk_exit_code(3, 5), 0, "partial failure");
        assert_eq!(bulk_exit_code(5, 5), 0, "all succeeded");
        assert_eq!(bulk_exit_code(0, 0), 0, "empty batch is not a failure");
    }

    #[cfg(unix)]
    #[test]
    fn read_bulk_input_rejects_fifo() {
        use std::os::unix::fs::FileTypeExt;
        use std::process::Command;

        let path =
            std::env::temp_dir().join(format!("seer-bulk-input-fifo-{}", std::process::id()));
        // Clean any leftover from a previous run.
        let _ = std::fs::remove_file(&path);

        // Create a FIFO via the system `mkfifo` binary. This keeps the test
        // dependency-free (no `nix`, no `libc` dev-dep) while still exercising
        // the exact filesystem type that motivated the hardening.
        let status = Command::new("mkfifo").arg(&path).status();
        let ok = match status {
            Ok(s) => s.success(),
            Err(_) => false,
        };
        if !ok {
            eprintln!("skipping FIFO test: mkfifo binary unavailable or failed");
            return;
        }

        let md = std::fs::metadata(&path).expect("stat fifo");
        assert!(md.file_type().is_fifo(), "expected a FIFO");
        assert!(
            !md.is_file(),
            "FIFO must not be classified as a regular file"
        );

        let err = read_bulk_input(&path).expect_err("FIFO must be rejected");
        assert!(
            err.contains("not a regular file"),
            "unexpected error message: {err}"
        );

        let _ = std::fs::remove_file(&path);
    }
}
