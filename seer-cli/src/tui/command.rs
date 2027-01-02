//! Parser for the `:` command line. Pure — returns a `CmdOutcome` the App
//! interprets. Mirrors the CLI/REPL command surface.

use seer_core::RecordType;

use crate::dig_args::{self, DigFlags};
use crate::dns_args;
use crate::tui::lenses;
use crate::tui::options::OptId;
use crate::tui::theme::Theme;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdOutcome {
    Noop,
    Quit,
    Help,
    Copy,
    SetFormat(String),
    BadFormat,
    /// `theme <name>` with a name `Theme::from_name` accepts.
    SetTheme(String),
    /// `theme` with a missing or unknown name.
    BadTheme,
    /// Switch to a lens (by cmd alias / key), optionally looking up a target.
    Lens {
        lens: String,
        target: Option<String>,
    },
    /// `lookup <domain>` or a bare domain.
    Lookup(String),
    /// `diff a.com b.com` — compare two domains.
    Diff {
        a: String,
        b: String,
    },
    /// `compare domain.com ns-a ns-b` — compare DNS between two nameservers.
    Compare {
        domain: String,
        a: String,
        b: String,
    },
    /// `dig [@server] <domain> [type] [+trace]` — the CLI/REPL dig syntax,
    /// for the one record type (default `A`) the DNS lens shows.
    Dig {
        domain: String,
        record_type: RecordType,
        /// `@server`; `None` keeps the lens's current nameserver.
        server: Option<String>,
        /// `+trace`: open the Trace lens rather than Records.
        trace: bool,
    },
    /// `watch add <domain>` / `watch remove <domain>` — edit the watchlist.
    WatchMutate {
        add: Option<String>,
        remove: Option<String>,
    },
    /// A recognized command with bad arguments; the message is shown as-is.
    Invalid(String),
    Unknown(String),
}

pub fn parse(raw: &str) -> CmdOutcome {
    let line = raw.trim();
    if line.is_empty() {
        return CmdOutcome::Noop;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    let head = parts[0].to_lowercase();

    match head.as_str() {
        "q" | "quit" | "exit" => return CmdOutcome::Quit,
        "help" | "h" | "?" => return CmdOutcome::Help,
        "copy" | "yank" | "y" => return CmdOutcome::Copy,
        "set" => {
            let what = parts.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
            let val = parts.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
            if what == "output" || what == "format" {
                // The CLI's and REPL's grammar, aliases (`md`, `yml`) included.
                if val.parse::<seer_core::output::OutputFormat>().is_ok() {
                    return CmdOutcome::SetFormat(val);
                }
                return CmdOutcome::BadFormat;
            }
            return CmdOutcome::Unknown(line.to_string());
        }
        "theme" => {
            let val = parts.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
            if Theme::from_name(&val).is_some() {
                return CmdOutcome::SetTheme(val);
            }
            return CmdOutcome::BadTheme;
        }
        "lookup" | "info" => {
            return match parts[1..] {
                [t] => CmdOutcome::Lookup(t.to_string()),
                [] => CmdOutcome::Unknown(line.to_string()),
                _ => CmdOutcome::Invalid(format!("usage: {head} <domain>")),
            };
        }
        _ => {}
    }

    if head == "diff" {
        return match parts[1..] {
            [a, b] => CmdOutcome::Diff {
                a: a.to_string(),
                b: b.to_string(),
            },
            [_, _, ..] => CmdOutcome::Invalid("usage: diff <domain-a> <domain-b>".to_string()),
            _ => CmdOutcome::Unknown(line.to_string()),
        };
    }
    if head == "compare" {
        // Bare `compare` opens the lens on the session target.
        if parts.len() == 1 {
            return CmdOutcome::Lens {
                lens: head,
                target: None,
            };
        }
        // The CLI and REPL grammar. A type other than A is refused rather
        // than dropped: the lens compares A records only.
        return match dns_args::parse_compare(&parts[1..]) {
            Ok(args) if args.record_type == RecordType::A => CmdOutcome::Compare {
                domain: args.domain,
                a: args.server_a,
                b: args.server_b,
            },
            Ok(_) => CmdOutcome::Invalid(compare_usage()),
            Err(message) => CmdOutcome::Invalid(message),
        };
    }
    if head == "dig" || head == "dns" {
        if parts.len() == 1 {
            return CmdOutcome::Lens {
                lens: head,
                target: None,
            };
        }
        return dig(&parts[1..]);
    }

    // Global lenses (no target domain): their arguments are subcommands, and
    // must never be mistaken for a domain — that would clobber the session
    // target with e.g. "add".
    if head == "watch" {
        let sub = parts.get(1).map(|s| s.to_lowercase());
        return match (sub.as_deref(), parts.get(2), parts.len()) {
            (None, _, _) | (Some("list"), None, 2) => CmdOutcome::Lens {
                lens: head,
                target: None,
            },
            (Some("add"), Some(d), 3) => CmdOutcome::WatchMutate {
                add: Some(d.to_string()),
                remove: None,
            },
            (Some("remove" | "rm"), Some(d), 3) => CmdOutcome::WatchMutate {
                add: None,
                remove: Some(d.to_string()),
            },
            _ => CmdOutcome::Invalid("usage: watch [list] · watch add|remove <domain>".to_string()),
        };
    }
    if head == "history" || head == "bulk" {
        if parts.len() > 1 {
            let usage = if head == "history" {
                "usage: history (in the pane: ↵ replay · c twice clears all)"
            } else {
                "usage: bulk — set Op, Source and Domains/File in Options (3), ↵ to run"
            };
            return CmdOutcome::Invalid(usage.to_string());
        }
        return CmdOutcome::Lens {
            lens: head,
            target: None,
        };
    }

    // A known lens command (whois, ssl, status, prop, rdap, ...).
    if let Some(idx) = lenses::find_by_cmd_or_key(&head) {
        // One target at most: a trailing record type or flag would be
        // dropped without a word, and the lens would run with its defaults.
        if parts.len() > 2 {
            // Options is only named when the lens has some to set.
            let tail = if lenses::lenses()[idx].options.is_empty() {
                ""
            } else {
                " — set its other settings in Options (3)"
            };
            return CmdOutcome::Invalid(format!("usage: {head} [domain]{tail}"));
        }
        return CmdOutcome::Lens {
            lens: head,
            target: parts.get(1).map(|s| s.to_string()),
        };
    }

    // A bare domain (contains a dot).
    if head.contains('.') {
        return CmdOutcome::Lookup(head);
    }

    CmdOutcome::Unknown(line.to_string())
}

/// `dig …` through the grammar the CLI and REPL share ([`dig_args`]),
/// so the same line means the same query everywhere, then narrowed to what
/// the DNS lens shows: one record type, as a full answer.
fn dig(args: &[&str]) -> CmdOutcome {
    let args = match dig_args::parse(args, DigFlags::default()) {
        Ok(args) => args,
        Err(message) => return CmdOutcome::Invalid(message),
    };
    if args.short {
        return CmdOutcome::Invalid(
            "+short prints bare values on the command line; the lens shows the whole answer"
                .to_string(),
        );
    }
    let &[record_type] = args.types.as_slice() else {
        let types: Vec<&str> = args.types.iter().map(|t| t.as_str()).collect();
        return CmdOutcome::Invalid(format!(
            "the DNS lens shows one record type at a time, got {}",
            types.join(" ")
        ));
    };
    CmdOutcome::Dig {
        domain: args.name,
        record_type,
        server: args.server,
        trace: args.trace,
    }
}

/// `compare`'s usage line. It points at Options for the record type only
/// when the Compare lens has that option; without it the lens compares A.
fn compare_usage() -> String {
    let has_type = lenses::find_by_cmd_or_key("compare").is_some_and(|idx| {
        lenses::lenses()[idx]
            .options
            .iter()
            .any(|o| o.id == OptId::RecordType)
    });
    let tail = if has_type {
        " — set the record type in Options (3)"
    } else {
        " (compares A records)"
    };
    format!("usage: compare <domain> <server-a> <server-b>{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quit() {
        assert_eq!(parse("q"), CmdOutcome::Quit);
        assert_eq!(parse("quit"), CmdOutcome::Quit);
        assert_eq!(parse("exit"), CmdOutcome::Quit);
    }

    #[test]
    fn parses_help_and_copy() {
        assert_eq!(parse("help"), CmdOutcome::Help);
        assert_eq!(parse("?"), CmdOutcome::Help);
        assert_eq!(parse("copy"), CmdOutcome::Copy);
        assert_eq!(parse("yank"), CmdOutcome::Copy);
    }

    #[test]
    fn parses_set_output() {
        assert_eq!(
            parse("set output json"),
            CmdOutcome::SetFormat("json".into())
        );
        assert_eq!(
            parse("set format yaml"),
            CmdOutcome::SetFormat("yaml".into())
        );
        assert_eq!(parse("set output md"), CmdOutcome::SetFormat("md".into()));
        assert_eq!(parse("set output yml"), CmdOutcome::SetFormat("yml".into()));
        assert_eq!(parse("set output bogus"), CmdOutcome::BadFormat);
    }

    /// The split-out DNS tools open by name; `compare` with arguments still
    /// runs a comparison.
    #[test]
    fn dns_tool_names_open_their_lenses() {
        for name in ["compare", "dnssec", "trace"] {
            assert_eq!(
                parse(name),
                CmdOutcome::Lens {
                    lens: name.into(),
                    target: None
                },
                "{name}"
            );
        }
        assert!(matches!(
            parse("compare example.com 1.1.1.1 8.8.8.8"),
            CmdOutcome::Compare { .. }
        ));
    }

    #[test]
    fn parses_theme_command() {
        assert_eq!(parse("theme latte"), CmdOutcome::SetTheme("latte".into()));
        assert_eq!(parse("theme frappe"), CmdOutcome::SetTheme("frappe".into()));
        // Args are lowercased before validation, so mixed case parses.
        assert_eq!(parse("theme LATTE"), CmdOutcome::SetTheme("latte".into()));
        assert_eq!(parse("theme Frappé"), CmdOutcome::SetTheme("frappé".into()));
        // Missing or unknown names both surface the standard error.
        assert_eq!(parse("theme"), CmdOutcome::BadTheme);
        assert_eq!(parse("theme mocha"), CmdOutcome::BadTheme);
    }

    #[test]
    fn parses_lens_with_and_without_target() {
        assert_eq!(
            parse("whois"),
            CmdOutcome::Lens {
                lens: "whois".into(),
                target: None
            }
        );
        assert_eq!(
            parse("ssl example.com"),
            CmdOutcome::Lens {
                lens: "ssl".into(),
                target: Some("example.com".into())
            }
        );
    }

    fn dig_of(domain: &str, record_type: RecordType) -> CmdOutcome {
        CmdOutcome::Dig {
            domain: domain.into(),
            record_type,
            server: None,
            trace: false,
        }
    }

    #[test]
    fn dig_parses_an_optional_record_type() {
        assert_eq!(
            parse("dig"),
            CmdOutcome::Lens {
                lens: "dig".into(),
                target: None
            }
        );
        assert_eq!(
            parse("dig example.com"),
            dig_of("example.com", RecordType::A)
        );
        // The type was previously dropped silently (always A).
        assert_eq!(
            parse("dig example.com mx"),
            dig_of("example.com", RecordType::MX)
        );
        assert!(
            matches!(parse("dig example.com BOGUS"), CmdOutcome::Invalid(m) if m.contains("BOGUS"))
        );
        assert!(matches!(
            parse("dig example.com MX extra"),
            CmdOutcome::Invalid(_)
        ));
    }

    /// The CLI/REPL grammar: any token order, `@server`, `+trace`, `-x`,
    /// and every type in `RecordType::ALL` (HTTPS, SVCB, CDS, CDNSKEY …).
    #[test]
    fn dig_shares_the_cli_grammar() {
        assert_eq!(
            parse("dig MX example.com"),
            dig_of("example.com", RecordType::MX)
        );
        assert_eq!(
            parse("dns @1.1.1.1 example.com https"),
            CmdOutcome::Dig {
                domain: "example.com".into(),
                record_type: RecordType::HTTPS,
                server: Some("1.1.1.1".into()),
                trace: false,
            }
        );
        assert_eq!(
            parse("dig example.com AAAA +trace"),
            CmdOutcome::Dig {
                domain: "example.com".into(),
                record_type: RecordType::AAAA,
                server: None,
                trace: true,
            }
        );
        assert_eq!(
            parse("dig -x 192.0.2.7"),
            dig_of("192.0.2.7", RecordType::PTR)
        );
        for name in RecordType::ALL_NAMES {
            let CmdOutcome::Dig { record_type, .. } = parse(&format!("dig example.com {name}"))
            else {
                panic!("{name} must parse as a record type");
            };
            assert_eq!(record_type.as_str(), *name);
        }
    }

    #[test]
    fn dig_rejects_what_the_lens_cannot_show() {
        let invalid = |line: &str| match parse(line) {
            CmdOutcome::Invalid(message) => message,
            other => panic!("{line}: expected Invalid, got {other:?}"),
        };
        assert!(invalid("dig example.com A MX").contains("one record type at a time, got A MX"));
        assert!(invalid("dig example.com +short").contains("+short"));
        // The shared parser's own errors come through verbatim.
        assert!(invalid("dig example.com +tcp").contains("unknown dig option '+tcp'"));
        assert!(invalid("dig @8.8.8.8 example.com +trace").contains("root servers"));
    }

    #[test]
    fn global_lens_arguments_are_subcommands_not_domains() {
        assert_eq!(
            parse("watch add example.org"),
            CmdOutcome::WatchMutate {
                add: Some("example.org".into()),
                remove: None
            }
        );
        assert_eq!(
            parse("watch remove example.org"),
            CmdOutcome::WatchMutate {
                add: None,
                remove: Some("example.org".into())
            }
        );
        for line in ["watch", "watch list"] {
            assert_eq!(
                parse(line),
                CmdOutcome::Lens {
                    lens: "watch".into(),
                    target: None
                },
                "{line}"
            );
        }
        for line in [
            "watch add",
            "watch frob x.com",
            "history clear",
            "bulk file.txt",
        ] {
            assert!(
                matches!(parse(line), CmdOutcome::Invalid(_)),
                "{line} must be rejected, not treated as a domain"
            );
        }
        assert_eq!(
            parse("history"),
            CmdOutcome::Lens {
                lens: "history".into(),
                target: None
            }
        );
    }

    /// `bulk <args>` points at Options (where Op, Source and the inputs are
    /// set now), not at the pane keys that were removed.
    #[test]
    fn bulk_usage_points_at_options() {
        let CmdOutcome::Invalid(msg) = parse("bulk file.txt") else {
            panic!("bulk with arguments is a usage error");
        };
        assert!(msg.contains("Options"), "{msg}");
        for removed in ["d domains", "f file", "r run"] {
            assert!(!msg.contains(removed), "names a removed key: {msg}");
        }
    }

    #[test]
    fn parses_bare_domain_and_lookup() {
        assert_eq!(
            parse("example.com"),
            CmdOutcome::Lookup("example.com".into())
        );
        assert_eq!(
            parse("lookup acme.io"),
            CmdOutcome::Lookup("acme.io".into())
        );
    }

    #[test]
    fn empty_is_noop_unknown_is_error() {
        assert_eq!(parse("   "), CmdOutcome::Noop);
        assert_eq!(
            parse("frobnicate"),
            CmdOutcome::Unknown("frobnicate".into())
        );
    }

    #[test]
    fn parses_new_lens_commands() {
        assert_eq!(
            parse("reverse 8.8.8.8"),
            CmdOutcome::Lens {
                lens: "reverse".into(),
                target: Some("8.8.8.8".into())
            }
        );
        assert_eq!(
            parse("tld .com"),
            CmdOutcome::Lens {
                lens: "tld".into(),
                target: Some(".com".into())
            }
        );
        assert_eq!(
            parse("diff a.com b.com"),
            CmdOutcome::Diff {
                a: "a.com".into(),
                b: "b.com".into()
            }
        );
        assert_eq!(
            parse("compare ex.com 8.8.8.8 1.1.1.1"),
            CmdOutcome::Compare {
                domain: "ex.com".into(),
                a: "8.8.8.8".into(),
                b: "1.1.1.1".into()
            }
        );
    }

    /// Regression: trailing arguments were dropped, so `:prop example.com MX`
    /// ran an A lookup, and the CLI's `compare` form parsed `MX` as a server.
    #[test]
    fn extra_arguments_are_refused_not_dropped() {
        for line in [
            "prop example.com MX",
            "compare example.com 8.8.8.8 1.1.1.1 MX",
            "compare example.com MX @8.8.8.8 @1.1.1.1",
            "diff a.com b.com c.com",
            "lookup a.com b.com",
        ] {
            assert!(matches!(parse(line), CmdOutcome::Invalid(_)), "{line}");
        }
        assert_eq!(
            parse("compare example.com @8.8.8.8 @1.1.1.1"),
            CmdOutcome::Compare {
                domain: "example.com".into(),
                a: "8.8.8.8".into(),
                b: "1.1.1.1".into(),
            }
        );
        assert!(matches!(parse("prop example.com"), CmdOutcome::Lens { .. }));
    }

    /// Regression: the TUI had its own compare grammar and refused a mix of
    /// `@server` and bare server, which `seer compare` accepts.
    #[test]
    fn compare_takes_the_cli_grammar() {
        assert_eq!(
            parse("compare example.com @8.8.8.8 1.1.1.1"),
            CmdOutcome::Compare {
                domain: "example.com".into(),
                a: "8.8.8.8".into(),
                b: "1.1.1.1".into(),
            }
        );
        assert!(matches!(
            parse("compare example.com 8.8.8.8"),
            CmdOutcome::Invalid(_)
        ));
    }

    /// Regression: the usage messages sent the user to Options (3) for a
    /// field the lens does not have (`:prop example.com MX`, then `3`
    /// answered "no options for Propagation"; Compare has no record type).
    #[test]
    fn usage_names_options_only_where_the_lens_has_them() {
        let usage = |line: &str| match parse(line) {
            CmdOutcome::Invalid(msg) => msg,
            other => panic!("{line}: expected a usage error, got {other:?}"),
        };
        // Every lens that reaches the generic message: Options is named
        // exactly when the lens declares some.
        let mut generic = 0;
        for lens in lenses::lenses() {
            let prefix = format!("usage: {} [domain]", lens.cmd);
            let msg = match parse(&format!("{} example.com extra", lens.cmd)) {
                CmdOutcome::Invalid(msg) if msg.starts_with(&prefix) => msg,
                _ => continue, // the command has its own grammar
            };
            generic += 1;
            assert_eq!(
                msg.contains("Options"),
                !lens.options.is_empty(),
                "{}: {msg}",
                lens.cmd
            );
        }
        assert!(
            generic > 5,
            "only {generic} lenses reached the generic usage"
        );
        assert_eq!(usage("prop example.com MX"), "usage: prop [domain]");
        assert_eq!(
            usage("rdap example.com x"),
            "usage: rdap [domain] — set its other settings in Options (3)"
        );
        // Compare has Server A/B but no record type to point at.
        assert_eq!(
            usage("compare example.com 8.8.8.8 1.1.1.1 MX"),
            "usage: compare <domain> <server-a> <server-b> (compares A records)"
        );
    }
}
