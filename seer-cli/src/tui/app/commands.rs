//! `:` command execution for [`App`], plus the option commits and target
//! routing the commands share.

use super::*;

impl App {
    pub(super) fn exec_command(&mut self, line: &str) -> Vec<Action> {
        match command::parse(line) {
            CmdOutcome::Noop => vec![],
            CmdOutcome::Quit => {
                self.should_quit = true;
                vec![Action::Quit]
            }
            CmdOutcome::Help => {
                self.help = true;
                vec![]
            }
            CmdOutcome::Copy => self.copy_action(),
            CmdOutcome::SetFormat(f) => {
                self.format = f.parse().unwrap_or(OutputFormat::Human);
                self.raw_scroll = 0;
                self.set_toast(Tone::Ok, &format!("output → {f}"));
                vec![]
            }
            CmdOutcome::BadFormat => {
                self.set_toast(Tone::Fail, "formats: human · json · yaml · markdown");
                vec![]
            }
            CmdOutcome::SetTheme(name) => {
                if self.set_theme_by_name(&name) {
                    let msg = format!("theme → {}", self.theme.name);
                    self.set_toast(Tone::Ok, &msg);
                } else {
                    // Parser validates names, but stay robust if they drift.
                    self.bad_theme_toast();
                }
                vec![]
            }
            CmdOutcome::BadTheme => {
                self.bad_theme_toast();
                vec![]
            }
            CmdOutcome::Lens { lens, target } => {
                // Smart :rdap <target>: route to the right RDAP query based on target type.
                if lens == "rdap" {
                    if let Some(t) = target {
                        return self.rdap_command(&t);
                    }
                }
                // `:tld <tld>` selects the TLD switcher slot rather than treating
                // the argument as a domain — `set_domain_and_fetch` here would clobber
                // the session domain with e.g. ".io".
                if lens == "tld" {
                    if let Some(t) = target {
                        return self.tld_command(&t);
                    }
                }
                let Some(i) = lenses::find_by_cmd_or_key(&lens) else {
                    return vec![];
                };
                // Validate first: a refused target leaves the view unchanged.
                let target = match target {
                    Some(t) => match self.target_or_toast(&t) {
                        Some(target) => Some(target),
                        None => return vec![],
                    },
                    None => None,
                };
                self.goto_lens(i);
                match target {
                    Some(target) => self.set_domain_and_fetch(target),
                    // A command is an explicit request: a heavy lens runs.
                    None => self.fetch_with_current(true),
                }
            }
            CmdOutcome::Lookup(d) => {
                let Some(target) = self.target_or_toast(&d) else {
                    return vec![];
                };
                self.goto_lens(0);
                self.set_domain_and_fetch(target)
            }
            CmdOutcome::Diff { a, b } => {
                // The options' commit-time checks come first: a refused B
                // leaves the view and the stored options unchanged.
                if !self.commit_command_options(LensKey::Diff, &[(OptId::SecondDomain, &b)]) {
                    return vec![];
                }
                let b = self
                    .options
                    .text(LensKey::Diff, OptId::SecondDomain)
                    .unwrap_or(b);
                self.goto_lens(LensKey::Diff.index());
                // A is the command's until the session target changes.
                self.panes.diff.a = a.clone();
                vec![self.fetch_action(FetchReq::Diff { a, b })]
            }
            CmdOutcome::Compare { domain, a, b } => {
                if !self.commit_command_options(
                    LensKey::Compare,
                    &[(OptId::ServerA, &a), (OptId::ServerB, &b)],
                ) {
                    return vec![];
                }
                self.goto_lens(LensKey::Compare.index());
                // The domain is the command's until the session target
                // changes; the resolvers are the options just committed.
                self.panes.compare.domain = Some(domain.clone());
                vec![self.fetch_action(FetchReq::Compare {
                    domain,
                    record_type: RecordType::A,
                    a,
                    b,
                })]
            }
            CmdOutcome::Dig {
                domain,
                record_type,
                server,
                trace,
            } => {
                let Some(target) = self.target_or_toast(&domain) else {
                    return vec![];
                };
                if let Some(server) = &server {
                    if !self.commit_command_options(LensKey::Dns, &[(OptId::Server, server)]) {
                        return vec![];
                    }
                }
                // `+trace` opens the Trace lens, anything else Records.
                let lens = if trace { LensKey::Trace } else { LensKey::Dns };
                self.goto_lens(lens.index());
                // The lens's request reads its options, so the cache check
                // refetches when only the type or server changed.
                self.options.set_record_type(lens, record_type);
                self.set_domain_and_fetch(target)
            }
            CmdOutcome::WatchMutate { add, remove } => {
                self.goto_lens(LensKey::Watch.index());
                vec![self.watch_mutate(add, remove)]
            }
            CmdOutcome::Invalid(msg) => {
                self.set_toast(Tone::Fail, &msg);
                vec![]
            }
            CmdOutcome::Unknown(c) => {
                self.set_toast(Tone::Fail, &format!("unknown command: {c}"));
                vec![]
            }
        }
    }

    /// Write a `:` command's option values through the same commit-time
    /// checks the Options box applies. All of them are checked before any
    /// is stored; on a refusal it toasts, changes nothing and returns false.
    pub(super) fn commit_command_options(
        &mut self,
        key: LensKey,
        values: &[(OptId, &str)],
    ) -> bool {
        let mut scratch = Options::default();
        for &(id, raw) in values {
            if let Err(msg) = scratch.commit_text(key, id, raw) {
                self.set_toast(Tone::Fail, &msg);
                return false;
            }
        }
        for &(id, raw) in values {
            // Checked above, so this only stores.
            let _ = self.options.commit_text(key, id, raw);
        }
        true
    }

    /// Handle `:rdap <target>` — sets the RDAP Query option from
    /// whether the target looks like an IP address, an ASN, or a domain name.
    pub(super) fn rdap_command(&mut self, target: &str) -> Vec<Action> {
        self.goto_lens(LensKey::Rdap.index());

        // IP address?
        if target.parse::<std::net::IpAddr>().is_ok() {
            self.options.set_choice(LensKey::Rdap, OptId::RdapQuery, 1);
            return vec![self.fetch_action(FetchReq::RdapIp(target.to_string()))];
        }

        // ASN? Match AS15169, as15169, or bare 15169.
        if let Some(asn) = parse_asn(target) {
            self.options.set_choice(LensKey::Rdap, OptId::RdapQuery, 2);
            return vec![self.fetch_action(FetchReq::RdapAsn(asn))];
        }

        // Default: domain lookup.
        self.options.set_choice(LensKey::Rdap, OptId::RdapQuery, 0);
        vec![self.fetch_action(FetchReq::RdapDomain(target.to_string()))]
    }

    /// Handle `:tld <tld>` — select the requested TLD slot in the switcher and
    /// fetch its info WITHOUT touching the global session domain. If the TLD is
    /// not one of the known slots, show an error toast and change nothing.
    pub(super) fn tld_command(&mut self, tld: &str) -> Vec<Action> {
        if !self.panes.tld.select(tld) {
            self.set_toast(Tone::Fail, &format!("unknown tld: {tld}"));
            return vec![];
        }
        self.goto_lens(LensKey::Tld.index());
        // `fetch_action` replaces any cached TLD state with Loading.
        vec![self.fetch_action(FetchReq::Tld(self.panes.tld.current()))]
    }

    /// Standard `:theme` error, naming the valid themes (mirrors BadFormat).
    pub(super) fn bad_theme_toast(&mut self) {
        let msg = format!("themes: {}", Theme::NAMES.join(" · "));
        self.set_toast(Tone::Fail, &msg);
    }
}
