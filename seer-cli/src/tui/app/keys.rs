//! Key handling for [`App`]: the per-section and per-pane key maps, the
//! field editors, the Options box and the normal-mode actions.

use super::*;

impl App {
    pub(super) fn on_key(&mut self, key: KeyEvent) -> Vec<Action> {
        // Mode-specific capture takes precedence.
        match std::mem::take(&mut self.input_mode) {
            InputMode::Command(buf) => return self.on_command_key(key, buf),
            InputMode::Field { target, buf } => return self.on_field_key(key, target, buf),
            InputMode::Normal => {}
        }
        // Only the confirming key, pressed next, completes an armed
        // destructive action; any other key disarms it.
        let confirm = self.confirm.take().map(|(c, _)| c);
        // Normal-mode bindings are bare keys, and the pane handlers / keymap
        // match on `key.code` alone — so Ctrl/Alt chords must stop here. In
        // raw mode Ctrl-C arrives as `Char('c') + CONTROL`: unfiltered, a
        // reflexive Ctrl-C on History wiped it (`c`), Ctrl-D removed a watched
        // domain, Ctrl-R/Ctrl-E started/exported a bulk run. Ctrl-C gets the
        // same quit hint as `q`; every other chord is ignored. (SHIFT is not
        // a chord — `G` must still work — and neither is AltGr.)
        if event::is_chord(&key) {
            let ctrl_c =
                key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
            if ctrl_c {
                return self.on_normal_action(KeyAction::QuitHint);
            }
            return vec![];
        }
        if self.help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
            ) {
                self.help = false;
            }
            return vec![];
        }
        // The raw view scrolls: PgUp/PgDn anywhere, j/k/↑/↓ in Details.
        if self.raw_view() {
            let details = self.section == Section::Details;
            let delta = match key.code {
                KeyCode::PageDown => Some(i32::from(PAGE_ROWS)),
                KeyCode::PageUp => Some(-i32::from(PAGE_ROWS)),
                KeyCode::Char('j') | KeyCode::Down if details => Some(1),
                KeyCode::Char('k') | KeyCode::Up if details => Some(-1),
                _ => None,
            };
            if let Some(delta) = delta {
                self.scroll_raw(delta);
                return vec![];
            }
        }
        if self.section == Section::Options {
            if let Some(actions) = self.on_options_key(key) {
                return actions;
            }
        }
        // Delegate to pane component when Details is focused.
        if let Some(actions) = self.handle_pane_key(key, confirm) {
            return actions;
        }
        // `/` opens the in-lens filter when a filterable result lens is in
        // Details; elsewhere it stays the domain-edit shortcut.
        let lens = self.current_lens();
        if key.code == KeyCode::Char('/')
            && self.section == Section::Details
            && lens.filterable()
            && matches!(self.state_of(self.lens), LensState::Loaded(_))
        {
            let cur = self.lens_filter.get(&lens.key).cloned().unwrap_or_default();
            self.input_mode = InputMode::Field {
                target: EditTarget::LensFilter,
                buf: cur.into(),
            };
            return vec![];
        }
        let Some(ka) = event::map(key) else {
            return vec![];
        };
        self.on_normal_action(ka)
    }

    pub(super) fn on_command_key(
        &mut self,
        key: KeyEvent,
        mut buf: crate::tui::line_editor::LineEditor,
    ) -> Vec<Action> {
        use crate::tui::line_editor::EditOutcome;
        match buf.handle_key(key) {
            EditOutcome::Cancel => vec![],
            EditOutcome::Submit => self.exec_command(buf.as_str()),
            EditOutcome::Continue => {
                self.input_mode = InputMode::Command(buf);
                vec![]
            }
        }
    }

    pub(super) fn on_field_key(
        &mut self,
        key: KeyEvent,
        target: EditTarget,
        mut buf: crate::tui::line_editor::LineEditor,
    ) -> Vec<Action> {
        use crate::tui::line_editor::EditOutcome;
        // The Domain section is a field: Tab / Shift-Tab commit it and move on.
        if target == EditTarget::Target && matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
            // Pick the next section while still on Domain: committing moves
            // focus to Function, which would shift the step by one.
            let next = self.next_section(key.code == KeyCode::Tab);
            let actions = self.apply_field(target, buf.as_str().trim().to_string());
            // A refused domain keeps the editor open: stay on Domain.
            if self.section != Section::Domain {
                self.set_section(next);
            }
            return actions;
        }
        match buf.handle_key(key) {
            EditOutcome::Cancel => {
                match target {
                    EditTarget::Target => self.section = Section::Function,
                    EditTarget::Option(_) => self.opt_error = None,
                    _ => {}
                }
                vec![]
            }
            EditOutcome::Submit => self.apply_field(target, buf.as_str().trim().to_string()),
            EditOutcome::Continue => {
                self.input_mode = InputMode::Field { target, buf };
                vec![]
            }
        }
    }

    pub(super) fn apply_field(&mut self, target: EditTarget, value: String) -> Vec<Action> {
        match target {
            EditTarget::Target => {
                if value.is_empty() {
                    self.section = Section::Function;
                    return vec![];
                }
                let Some(target) = self.target_or_toast(&value) else {
                    // Refused: keep the editor open on the typed text, as a
                    // refused option value stays.
                    self.section = Section::Domain;
                    self.input_mode = InputMode::Field {
                        target: EditTarget::Target,
                        buf: value.into(),
                    };
                    return vec![];
                };
                self.section = Section::Function;
                // An unchanged domain only moves focus: no re-run, and the
                // selection stays.
                if self.domain.as_deref() == Some(target.as_str()) {
                    // …unless the function failed: committing retries it.
                    if matches!(self.state_of(self.lens), LensState::Error(_)) {
                        return self.fetch_with_current(false);
                    }
                    return vec![];
                }
                // Re-run the current function, not Overview. Not explicit:
                // a heavy lens still waits for ↵.
                self.set_domain_and_fetch_with(target, false)
            }
            EditTarget::Option(id) => {
                let key = self.current_lens().key;
                match self.options.commit_text(key, id, &value) {
                    Ok(true) => self.option_changed(false),
                    Ok(false) => {
                        self.opt_error = None;
                        vec![]
                    }
                    Err(msg) => {
                        // Refused: keep the editor open on the typed text,
                        // as Domain does, so it can be corrected.
                        self.opt_error = Some(id);
                        self.set_toast(Tone::Fail, &msg);
                        self.input_mode = InputMode::Field {
                            target,
                            buf: value.into(),
                        };
                        vec![]
                    }
                }
            }
            EditTarget::Switcher => match lenses::switch_matches(&value).first() {
                Some(&i) => self.nav_to(i),
                None => {
                    let msg = format!("no lens matches “{value}”");
                    self.set_toast(Tone::Warn, &seer_core::output::sanitize_line(&msg));
                    vec![]
                }
            },
            EditTarget::LensFilter => {
                // Commit the filter for the current lens; empty clears it.
                let key = self.current_lens().key;
                if value.is_empty() {
                    self.lens_filter.remove(&key);
                } else {
                    self.lens_filter.insert(key, value);
                }
                self.sel = 0;
                vec![]
            }
            EditTarget::WatchAdd => {
                if value.is_empty() {
                    return vec![];
                }
                vec![self.watch_mutate(Some(value), None)]
            }
            EditTarget::TldFilter => {
                // Commit the filter, then load details for the first match so the
                // detail panel reflects the new selection without an extra ↵.
                self.panes.tld.set_filter(value);
                let cur = self.panes.tld.current();
                if cur.is_empty() {
                    self.states.remove(&LensKey::Tld);
                    vec![]
                } else {
                    vec![self.fetch_action(FetchReq::Tld(cur))]
                }
            }
        }
    }

    /// A watchlist edit: the lens shows Loading until the refresh that
    /// follows the edit lands under the generation bumped here (see mod.rs).
    pub(super) fn watch_mutate(&mut self, add: Option<String>, remove: Option<String>) -> Action {
        let gen = self.bump_fetch_gen(LensKey::Watch);
        // An edit made while an earlier one still refreshes starts from the
        // results that one did.
        if let Some(LensState::Loaded(LensData::Watch(report))) =
            self.states.insert(LensKey::Watch, LensState::Loading)
        {
            self.watch_known = report.results;
        }
        Action::WatchMutate {
            add,
            remove,
            gen,
            known: self.watch_known.clone(),
        }
    }

    /// Whether `gen` is still `lens`'s newest request.
    pub(super) fn is_current(&self, lens: LensKey, gen: u64) -> bool {
        self.fetch_gen.get(&lens).copied().unwrap_or(0) == gen
    }

    pub(super) fn handle_pane_key(
        &mut self,
        key: KeyEvent,
        confirm: Option<Confirm>,
    ) -> Option<Vec<Action>> {
        if self.section != Section::Details {
            return None;
        }
        let lens_key = self.current_lens().key;
        // Watch and history actions need App state (selected row, loaded
        // data), so they are handled here; unhandled keys fall through to
        // normal nav.
        match lens_key {
            LensKey::Watch => return self.handle_watch_key(key, confirm),
            LensKey::History => return self.handle_history_key(key, confirm),
            _ => {}
        }
        let domain = self.domain.clone();
        let outcome = self
            .panes
            .handle_key(lens_key, key, domain.as_deref(), &self.options)?;
        Some(self.apply_pane_outcome(outcome))
    }

    /// Arm `action` for a confirming second press of the same key, telling
    /// the user what it will do.
    pub(super) fn arm(&mut self, action: Confirm, msg: &str) {
        self.set_toast(Tone::Warn, msg);
        self.confirm = Some((action, TOAST_TICKS));
    }

    /// Watch lens key handling (App-side — needs selected row + loaded data).
    /// Returns `Some(actions)` for consumed keys, `None` to fall through.
    pub(super) fn handle_watch_key(
        &mut self,
        key: KeyEvent,
        confirm: Option<Confirm>,
    ) -> Option<Vec<Action>> {
        match key.code {
            KeyCode::Char('a') => {
                self.input_mode = InputMode::Field {
                    target: EditTarget::WatchAdd,
                    buf: crate::tui::line_editor::LineEditor::new(),
                };
                Some(vec![])
            }
            // Removing asks for a second `d` first.
            KeyCode::Char('d') => {
                let domain = self.selected_watch_domain()?;
                let armed = Confirm::Unwatch(domain.clone());
                if confirm.as_ref() == Some(&armed) {
                    return Some(vec![self.watch_mutate(None, Some(domain))]);
                }
                let msg = format!("press d again to stop watching {domain}");
                self.arm(armed, &seer_core::output::sanitize_line(&msg));
                Some(vec![])
            }
            KeyCode::Enter => {
                let domain = self.selected_watch_domain()?;
                Some(self.open_overview(&domain))
            }
            _ => None,
        }
    }

    /// History lens key handling (App-side).
    pub(super) fn handle_history_key(
        &mut self,
        key: KeyEvent,
        confirm: Option<Confirm>,
    ) -> Option<Vec<Action>> {
        match key.code {
            KeyCode::Enter => {
                let domain = self.selected_history_domain()?;
                Some(self.open_overview(&domain))
            }
            // Clearing asks for a second `c` first, and says it empties the
            // whole store: a `/`-filter narrows the view, not the clear.
            KeyCode::Char('c') => {
                if confirm == Some(Confirm::ClearHistory) {
                    let gen = self.bump_fetch_gen(LensKey::History);
                    self.states.insert(LensKey::History, LensState::Loading);
                    return Some(vec![Action::HistoryClear { gen }]);
                }
                let total = match self.state_of(self.lens) {
                    LensState::Loaded(LensData::History(entries)) => entries.len(),
                    _ => 0,
                };
                let msg = format!("press c again to delete ALL {total} history entries");
                self.arm(Confirm::ClearHistory, &msg);
                Some(vec![])
            }
            _ => None,
        }
    }

    /// Replay a stored domain (a watch or history row) on the Overview.
    pub(super) fn open_overview(&mut self, domain: &str) -> Vec<Action> {
        let Some(target) = self.target_or_toast(domain) else {
            return vec![];
        };
        self.goto_lens(0);
        self.set_domain_and_fetch(target)
    }

    /// Returns the domain of the currently selected watchlist row, if available.
    pub(super) fn selected_watch_domain(&self) -> Option<String> {
        if let LensState::Loaded(LensData::Watch(w)) = self.state_of(self.lens) {
            w.results.get(self.sel).map(|r| r.domain.clone())
        } else {
            None
        }
    }

    /// Returns the domain of the currently selected history entry, if available.
    /// `sel` indexes the FILTERED view (`row_count` counts filtered rows), so
    /// the active `/`-filter must be applied before indexing.
    pub(super) fn selected_history_domain(&self) -> Option<String> {
        let LensState::Loaded(data) = self.state_of(self.lens) else {
            return None;
        };
        if let LensData::History(entries) = data {
            crate::tui::filter::history_rows(entries, &self.active_filter())
                .nth(self.sel)
                .map(|e| e.domain.clone())
        } else {
            None
        }
    }

    pub(super) fn apply_pane_outcome(&mut self, outcome: PaneOutcome) -> Vec<Action> {
        match outcome {
            PaneOutcome::None => vec![],
            // `fetch_action` marks the lens Loading (spinner, not idle hint).
            PaneOutcome::Fetch(req) => vec![self.fetch_action(req)],
            PaneOutcome::Action(a) => vec![a],
            PaneOutcome::EditField(target) => {
                let cur = match target {
                    EditTarget::TldFilter => self.panes.tld.filter.clone(),
                    _ => String::new(),
                };
                self.input_mode = InputMode::Field {
                    target,
                    buf: cur.into(),
                };
                vec![]
            }
            PaneOutcome::Toast { tone, msg } => {
                self.set_toast(tone, &msg);
                vec![]
            }
        }
    }

    pub(super) fn on_normal_action(&mut self, ka: KeyAction) -> Vec<Action> {
        let n_lenses = lenses::lenses().len();
        match ka {
            KeyAction::Down => {
                if self.section == Section::Function {
                    return self.nav_to((self.lens + 1) % n_lenses);
                }
                let max = self.row_count().saturating_sub(1);
                self.sel = (self.sel + 1).min(max);
                vec![]
            }
            KeyAction::Up => {
                if self.section == Section::Function {
                    return self.nav_to((self.lens + n_lenses - 1) % n_lenses);
                }
                self.sel = self.sel.saturating_sub(1);
                vec![]
            }
            KeyAction::Top => {
                if self.section == Section::Function {
                    return self.nav_to(0);
                }
                self.sel = 0;
                vec![]
            }
            KeyAction::Bottom => {
                if self.section == Section::Function {
                    return self.nav_to(n_lenses - 1);
                }
                self.sel = self.row_count().saturating_sub(1);
                vec![]
            }
            KeyAction::NextGroup => self.nav_to(lenses::group_start(self.lens, true)),
            KeyAction::PrevGroup => self.nav_to(lenses::group_start(self.lens, false)),
            KeyAction::NextSection => {
                let next = self.next_section(true);
                self.set_section(next);
                vec![]
            }
            KeyAction::PrevSection => {
                let next = self.next_section(false);
                self.set_section(next);
                vec![]
            }
            KeyAction::JumpSection(i) => {
                let Some(&section) = Section::ALL.get(i) else {
                    return vec![];
                };
                if section == Section::Options && self.visible_options().is_empty() {
                    let msg = format!("no options for {}", self.current_lens().label);
                    self.set_toast(Tone::Info, &msg);
                    return vec![];
                }
                self.set_section(section);
                vec![]
            }
            KeyAction::EnterPane => {
                let lens = self.current_lens();
                // ↵ runs a heavy lens that has not run for this target yet
                // (or failed): navigation leaves it waiting for this.
                if lens.heavy
                    && self.domain.is_some()
                    && matches!(
                        self.state_of(self.lens),
                        LensState::Idle | LensState::Error(_)
                    )
                {
                    self.states.remove(&lens.key);
                    return self.fetch_with_current(true);
                }
                if self.section != Section::Function {
                    return vec![];
                }
                // ↵ retries a failed lookup, whatever the lens.
                if matches!(self.state_of(self.lens), LensState::Error(_)) {
                    let actions = self.fetch_with_current(true);
                    if !actions.is_empty() {
                        return actions;
                    }
                }
                // Follow and Bulk start from here; if they cannot (no
                // domain, no inputs), Options is where to supply them. A run
                // in progress is refused where focus is.
                if matches!(lens.key, LensKey::Follow | LensKey::Bulk) {
                    let running = self.stream_running(lens.key);
                    return match self.start_run(lens.key) {
                        Some(PaneOutcome::Action(a)) => vec![a],
                        refused if running => {
                            refused.map_or_else(Vec::new, |o| self.apply_pane_outcome(o))
                        }
                        refused => {
                            self.set_section(Section::Options);
                            refused.map_or_else(Vec::new, |o| self.apply_pane_outcome(o))
                        }
                    };
                }
                // Options first; else Details. Interactive lenses focus even
                // with no rows: their in-pane controls work without loaded
                // data. The raw view focuses to scroll with j/k.
                if !self.visible_options().is_empty() {
                    self.set_section(Section::Options);
                } else if self.row_count() > 0 || lens.interactive || self.raw_view() {
                    self.set_section(Section::Details);
                }
                vec![]
            }
            KeyAction::Back => {
                self.section = Section::Function;
                vec![]
            }
            KeyAction::ToggleRaw => {
                self.raw_scroll = 0;
                self.format = if self.format == OutputFormat::Human {
                    self.set_toast(Tone::Info, "raw output → json (:set output yaml|markdown)");
                    OutputFormat::Json
                } else {
                    self.set_toast(Tone::Ok, "human view");
                    OutputFormat::Human
                };
                vec![]
            }
            KeyAction::Copy => self.copy_action(),
            KeyAction::EditDomain => {
                self.set_section(Section::Domain);
                vec![]
            }
            KeyAction::Command => {
                self.input_mode = InputMode::Command(crate::tui::line_editor::LineEditor::new());
                vec![]
            }
            KeyAction::Switcher => {
                self.input_mode = InputMode::Field {
                    target: EditTarget::Switcher,
                    buf: crate::tui::line_editor::LineEditor::new(),
                };
                vec![]
            }
            KeyAction::Help => {
                self.help = true;
                vec![]
            }
            KeyAction::QuitHint => {
                self.set_toast(Tone::Info, "type :q to quit");
                vec![]
            }
        }
    }

    /// Options-section keys: move between fields, step a value, or `↵` to
    /// type one (Text / Number / Nameserver) or run (Follow, Bulk, heavy
    /// lenses) / go to Details. `None` lets global keys through.
    pub(super) fn on_options_key(&mut self, key: KeyEvent) -> Option<Vec<Action>> {
        let specs = self.visible_options();
        let spec = *specs.get(self.opt_cursor)?;
        let lens = self.current_lens();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.opt_cursor = (self.opt_cursor + 1).min(specs.len() - 1);
                Some(vec![])
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.opt_cursor = self.opt_cursor.saturating_sub(1);
                Some(vec![])
            }
            KeyCode::Char('l') | KeyCode::Right | KeyCode::Char('h') | KeyCode::Left => {
                let forward = matches!(key.code, KeyCode::Char('l') | KeyCode::Right);
                if self.options.cycle(lens.key, spec.id, forward) {
                    // A Source change can hide the field under the cursor.
                    let last = self.visible_options().len().saturating_sub(1);
                    self.opt_cursor = self.opt_cursor.min(last);
                    return Some(self.option_changed(true));
                }
                Some(vec![])
            }
            KeyCode::Enter if spec.is_typed() => {
                let (value, placeholder) = self.options.display(lens.key, spec);
                let buf = if placeholder || value == "system" {
                    String::new()
                } else {
                    value
                };
                self.input_mode = InputMode::Field {
                    target: EditTarget::Option(spec.id),
                    buf: buf.into(),
                };
                Some(vec![])
            }
            KeyCode::Enter => Some(self.submit_options()),
            _ => None,
        }
    }

    /// `↵` on a chosen (not typed) field: start Follow / Bulk, run a heavy
    /// lens, else look at the result.
    pub(super) fn submit_options(&mut self) -> Vec<Action> {
        let key = self.current_lens().key;
        if let Some(outcome) = self.start_run(key) {
            return self.apply_pane_outcome(outcome);
        }
        if self.current_lens().heavy {
            self.states.remove(&key);
            return self.fetch_with_current(true);
        }
        self.set_section(Section::Details);
        vec![]
    }

    /// Start the streaming run for `key` from its options: the one path
    /// `↵` takes from Function and from Options. `None` for a lens that
    /// does not stream; a refusal (no domain, nothing to run over) comes
    /// back as a toast outcome.
    pub(super) fn start_run(&mut self, key: LensKey) -> Option<PaneOutcome> {
        match key {
            LensKey::Follow => {
                let Some(domain) = self.domain.clone() else {
                    return Some(PaneOutcome::Toast {
                        tone: Tone::Info,
                        msg: "enter a domain first (1)".to_string(),
                    });
                };
                let (count, secs) = self.options.follow_run()?;
                Some(self.panes.follow.start(&domain, count, secs))
            }
            LensKey::Bulk => {
                let (op, input) = self.options.bulk_run()?;
                Some(self.panes.bulk.start(op, input))
            }
            _ => None,
        }
    }

    /// Build a Copy action from the current lens's loaded output.
    pub(super) fn copy_action(&mut self) -> Vec<Action> {
        let label = self.current_lens().label;
        // History has no prose form (the shared payload serializer yields a
        // placeholder string for human and Markdown), so copying would put
        // that placeholder on the clipboard and still report success. JSON
        // and YAML serialize the entries.
        let structured = matches!(self.format, OutputFormat::Json | OutputFormat::Yaml);
        if self.current_lens().key == LensKey::History && !structured {
            self.set_toast(
                Tone::Info,
                "history copies as json or yaml (:set output json) — or ↵ replays an entry",
            );
            return vec![];
        }
        match self.state_of(self.lens) {
            LensState::Loaded(data) => {
                let fmt = if self.format == OutputFormat::Human {
                    OutputFormat::Markdown
                } else {
                    self.format
                };
                let text = crate::payload::serialize(data, fmt);
                vec![Action::Copy {
                    text,
                    label: format!("{label} as {fmt:?}").to_lowercase(),
                }]
            }
            _ => {
                self.set_toast(Tone::Fail, "nothing to copy yet");
                vec![]
            }
        }
    }
}
