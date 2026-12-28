//! The REPL's command catalog: every command's name, aliases, argument usage,
//! and help line in one table. Tab completion, typing hints, `help`, and
//! usage errors all read from it, so they cannot drift from one another.

/// One REPL command.
pub struct ReplCommand {
    pub name: &'static str,
    /// Arguments after the name — the typing hint, the `help` row, and the
    /// usage error all show this.
    pub usage: &'static str,
    pub about: &'static str,
}

const fn cmd(name: &'static str, usage: &'static str, about: &'static str) -> ReplCommand {
    ReplCommand { name, usage, about }
}

/// A `help` section: its title, commands, and an optional dimmed note line.
pub struct Section {
    pub title: &'static str,
    pub commands: &'static [ReplCommand],
    pub note: Option<fn() -> String>,
}

/// Every command, grouped as `help` shows them.
pub const SECTIONS: &[Section] = &[
    Section {
        title: "LOOKUP COMMANDS",
        commands: &[
            cmd(
                "lookup",
                "<domain>",
                "Smart lookup (or just type a domain directly)",
            ),
            cmd(
                "info",
                "<domain>",
                "Comprehensive domain info (RDAP + WHOIS merged)",
            ),
            cmd("whois", "<domain>", "Query WHOIS information"),
            cmd("rdap", "<domain|ip|asn>", "Query RDAP registry data"),
        ],
        note: None,
    },
    Section {
        title: "DNS COMMANDS",
        commands: &[
            cmd(
                "dig",
                crate::dig_args::USAGE,
                "Query DNS records like dig (-x <ip>: reverse)",
            ),
            cmd("prop", "<domain> [type]", "Check DNS propagation globally"),
            cmd(
                "follow",
                crate::dns_args::FOLLOW_USAGE,
                "Monitor DNS records over time",
            ),
            cmd(
                "compare",
                crate::dns_args::COMPARE_USAGE,
                "Compare DNS records across nameservers",
            ),
            cmd(
                "delegation",
                "<domain>",
                "Check NS delegation health (parent vs zone, lameness)",
            ),
        ],
        note: Some(|| format!("Record types: {}", *crate::VALID_RECORD_TYPES)),
    },
    Section {
        title: "UTILITY COMMANDS",
        commands: &[
            cmd("reverse", "<ip>", "Reverse DNS lookup for an IP"),
            cmd(
                "avail",
                "<domain>",
                "Check domain registration availability",
            ),
            cmd("dnssec", "<domain>", "Check DNSSEC configuration"),
            cmd(
                "tld",
                "<tld>",
                "Look up TLD info (WHOIS server, RDAP, registry)",
            ),
            cmd(
                "subdomains",
                "<domain> [--resolve | --diff] [--record]",
                "Enumerate subdomains via CT logs (classify, baseline diff)",
            ),
            cmd(
                "doctor",
                "",
                "Diagnose seer environment (config, DNS, WHOIS, RDAP)",
            ),
        ],
        note: None,
    },
    Section {
        title: "STATUS & SSL",
        commands: &[
            cmd(
                "status",
                "<domain>",
                "Check HTTP, SSL, and domain expiration",
            ),
            cmd("ssl", "<domain>", "Inspect SSL certificate chain and SANs"),
        ],
        note: None,
    },
    Section {
        title: "SECURITY",
        commands: &[
            cmd("caa", "<domain>", "Look up CAA (cert authority) policy"),
            cmd(
                "blocklist",
                "<domain>",
                "Check the domain and its mail hosts against DNS blocklists",
            ),
            cmd(
                "routing",
                "<domain>",
                "Origin AS and RPKI validity of web, mail and NS addresses",
            ),
            cmd(
                "posture",
                "<domain>",
                "Email/DNS posture (SPF, DMARC, MTA-STS, TLS-RPT, BIMI, DANE)",
            ),
            cmd(
                "headers",
                "<domain>",
                "Audit HTTP security headers + cookie flags",
            ),
            cmd(
                "audit",
                "<domain>",
                "Graded security audit (email, web, TLS, DNS, takeover, registration)",
            ),
            cmd(
                "takeover",
                "<domain> [--host <host>]...",
                "Scan subdomains for takeover exposure",
            ),
            cmd(
                "confusables",
                "<domain>",
                "Find registered look-alike domains",
            ),
        ],
        note: None,
    },
    Section {
        title: "INTELLIGENCE",
        commands: &[
            cmd(
                "abuse",
                "<domain|url>",
                "Who to report a domain to (registrar, hosting, DNS, mail)",
            ),
            cmd(
                "parked",
                "<domain>",
                "Classify as parked, for sale, redirecting or live",
            ),
            cmd(
                "stack",
                "<domain>",
                "Providers behind the domain's DNS, mail and web",
            ),
            cmd(
                "sweep",
                "<label>",
                "Look one label up across the default TLD list",
            ),
            cmd(
                "svcb",
                "<domain>",
                "HTTPS record, HTTP/3 and ECH advertisement",
            ),
            cmd(
                "evidence",
                "<domain>",
                "Capture a hashed record of registration, DNS, cert and HTTP",
            ),
            cmd(
                "portfolio",
                "",
                "Roll up the watchlist: expiry, registrars, locks, DNSSEC",
            ),
        ],
        note: Some(|| {
            "`seer zone` and `seer report` read files and are run from the shell.".to_string()
        }),
    },
    Section {
        title: "COMPARISON",
        commands: &[cmd(
            "diff",
            "<domain1> <domain2>",
            "Compare two domains side-by-side",
        )],
        note: None,
    },
    Section {
        title: "MONITORING",
        commands: &[
            cmd(
                "watch",
                "[add|remove <domain>... | list]",
                "Check watchlist / add / remove / list",
            ),
            cmd("history", "[<domain> | --clear]", "View lookup history"),
            cmd(
                "drift",
                "<domain> [--record]",
                "Detect drift vs the last stored lookup",
            ),
        ],
        note: None,
    },
    Section {
        title: "BULK OPERATIONS",
        commands: &[cmd(
            "bulk",
            "<operation> <file> [type] [-o output.csv] [--progress <mode>]",
            "Run bulk operations from file (bulk -h for details)",
        )],
        note: Some(|| format!("Operations: {}", *crate::ops::BULK_OPS_SUMMARY)),
    },
    Section {
        title: "SETTINGS",
        commands: &[
            cmd(
                "set",
                "output <human|json|yaml|markdown>",
                "Change output format",
            ),
            cmd(
                "copy",
                "[markdown|json|yaml]",
                "Copy last result to clipboard (default: markdown)",
            ),
            cmd(
                "logs",
                "[status | on [--level <level>] | off | export [--since <span>] [--level <level>] [--redact] [-o <file>] | clear]",
                "Local log file: on/off, status, JSON export, clear",
            ),
            cmd("clear", "", "Clear screen"),
            cmd("help", "", "Show this help"),
            cmd("exit", "", "Exit the program"),
        ],
        note: None,
    },
];

/// A command the welcome screen suggests: `<command> <domain> <args>`.
pub struct Starter {
    pub command: &'static str,
    /// Arguments after the domain (empty for none).
    pub args: &'static str,
    pub about: &'static str,
}

/// The welcome screen's starter commands, in the order shown. Each names a
/// catalog command that takes a domain first (test-enforced).
pub const STARTERS: &[Starter] = &[
    Starter {
        command: "lookup",
        args: "",
        about: "registration data, RDAP first",
    },
    Starter {
        command: "dig",
        args: "MX",
        about: "DNS records, dig style",
    },
    Starter {
        command: "status",
        args: "",
        about: "HTTP, SSL and expiry in one check",
    },
    Starter {
        command: "audit",
        args: "",
        about: "graded security audit",
    },
];

/// The welcome screen's tips: an invocation and what it does, one picked at
/// random at each start. The first word of each invocation is a catalog
/// command, and each tip fits an 80-column line (both test-enforced).
pub const TIPS: &[(&str, &str)] = &[
    (
        "lookup <domain>",
        "or just type the domain, no command needed",
    ),
    ("info <domain>", "merges RDAP and WHOIS into one view"),
    (
        "whois <domain>",
        "asks the registry's WHOIS server directly",
    ),
    (
        "rdap AS15169",
        "RDAP also takes IP addresses and AS numbers",
    ),
    ("dig <name> +trace", "walks the delegation from the root"),
    ("dig <name> +short", "prints only the record values"),
    (
        "dig @1.1.1.1 <name> MX",
        "asks one nameserver of your choice",
    ),
    (
        "prop <domain> TXT",
        "checks a change has reached public resolvers",
    ),
    (
        "follow <domain> 30 2 --changes-only",
        "prints only changes, every 2 min",
    ),
    (
        "compare <domain> <server1> <server2>",
        "spots nameservers that disagree",
    ),
    (
        "delegation <domain>",
        "finds lame nameservers and parent/zone mismatches",
    ),
    ("reverse <ip>", "finds the hostname behind an address"),
    ("avail <domain>", "checks whether a name can be registered"),
    ("dnssec <domain>", "checks the DNSSEC chain of trust"),
    ("tld io", "shows a TLD's registry, WHOIS and RDAP servers"),
    (
        "subdomains <domain> --record",
        "saves a baseline for `--diff` later",
    ),
    (
        "subdomains <domain> --resolve",
        "resolves each name found in CT logs",
    ),
    (
        "doctor",
        "checks your config and DNS, WHOIS and RDAP reachability",
    ),
    (
        "status <domain>",
        "checks HTTP, the certificate and expiry at once",
    ),
    (
        "ssl <domain>",
        "shows the certificate chain, SANs and days left",
    ),
    (
        "audit <domain>",
        "grades email, web, TLS and DNS from A+ to F",
    ),
    (
        "posture <domain>",
        "checks SPF, DMARC, MTA-STS, BIMI and DANE",
    ),
    (
        "headers <domain>",
        "audits security headers and cookie flags",
    ),
    ("caa <domain>", "shows which CAs may issue certificates"),
    (
        "blocklist <domain>",
        "checks the domain and its mail hosts on blocklists",
    ),
    ("routing <domain>", "shows origin AS and RPKI validity"),
    (
        "takeover <domain> --host <host>",
        "checks hosts you name for takeover risk",
    ),
    (
        "confusables <domain>",
        "finds registered look-alike domains",
    ),
    ("abuse <url>", "finds who to report a domain to"),
    (
        "parked <domain>",
        "tells parked, for-sale and live sites apart",
    ),
    ("stack <domain>", "names the DNS, mail and web providers"),
    ("sweep <label>", "checks one name across the default TLDs"),
    (
        "svcb <domain>",
        "shows HTTP/3 and ECH from the HTTPS record",
    ),
    (
        "evidence <domain>",
        "captures a hashed snapshot for your records",
    ),
    (
        "portfolio",
        "rolls up expiry, registrars and locks for your watchlist",
    ),
    (
        "diff <domain1> <domain2>",
        "compares two domains side by side",
    ),
    ("watch add <domain>", "tracks a domain's expiry and health"),
    ("watch", "checks every domain on your watchlist at once"),
    ("history <domain>", "shows past lookups of one domain"),
    (
        "drift <domain>",
        "shows what changed since the last stored lookup",
    ),
    (
        "drift <domain> --record",
        "stores this lookup as the new baseline",
    ),
    (
        "bulk status domains.txt -o out.csv",
        "checks a whole list into a CSV",
    ),
    ("set output json", "switches every result to JSON"),
    ("copy", "puts the last result on your clipboard"),
    (
        "copy json",
        "copies the last result as JSON instead of Markdown",
    ),
    (
        "logs on",
        "keeps a local log file that never leaves your machine",
    ),
    (
        "logs export --since 7d --redact",
        "exports logs with names masked",
    ),
    ("help", "lists every command, and Tab completes them"),
];

/// Whether `command`'s first positional argument is a domain name, read
/// from its usage string (`<domain…>`, or dig's `<name>`).
pub fn takes_domain(command: &ReplCommand) -> bool {
    command.usage.contains("<domain") || command.usage.contains("<name>")
}

/// Alternate spellings and the command each one means.
pub const ALIASES: &[(&str, &str)] = &[
    ("dns", "dig"),
    ("propagation", "prop"),
    ("subs", "subdomains"),
    ("?", "help"),
    ("quit", "exit"),
    ("q", "exit"),
];

/// Every command in catalog order.
pub fn commands() -> impl Iterator<Item = &'static ReplCommand> {
    SECTIONS.iter().flat_map(|section| section.commands)
}

/// The canonical name for `word` (already lowercased): aliases resolve to
/// their command, anything else is returned unchanged.
pub fn canonical(word: &str) -> &str {
    ALIASES
        .iter()
        .find(|(alias, _)| *alias == word)
        .map_or(word, |(_, name)| name)
}

/// The catalog entry for a command name or alias.
pub fn find(word: &str) -> Option<&'static ReplCommand> {
    let name = canonical(word);
    commands().find(|c| c.name == name)
}

/// `Usage: <name> <usage>` for a command name or alias.
pub fn usage(word: &str) -> String {
    match find(word) {
        Some(c) => format!("Usage: {} {}", c.name, c.usage)
            .trim_end()
            .to_string(),
        None => format!("Usage: {}", word),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_aliases_are_unique_and_aliases_resolve() {
        let mut seen = std::collections::HashSet::new();
        for word in commands()
            .map(|c| c.name)
            .chain(ALIASES.iter().map(|(a, _)| *a))
        {
            assert!(seen.insert(word), "{word} is listed twice");
        }
        for (alias, name) in ALIASES {
            assert!(find(alias).is_some_and(|c| c.name == *name), "{alias}");
        }
    }

    #[test]
    fn starters_and_tips_name_catalog_commands() {
        for starter in STARTERS {
            let command = find(starter.command);
            assert!(
                command.is_some_and(takes_domain),
                "{} is not a command that takes a domain",
                starter.command
            );
        }
        assert!(!TIPS.is_empty());
        for (invocation, about) in TIPS {
            let word = invocation.split(' ').next().unwrap();
            assert!(find(word).is_some(), "{word} is not a command");
            let width = "  Tip: ".len() + invocation.chars().count() + 1 + about.chars().count();
            assert!(width <= 80, "the {invocation} tip is {width} columns");
        }
    }

    #[test]
    fn usage_names_the_canonical_command() {
        assert_eq!(
            usage("dns"),
            "Usage: dig [@server] <name> [type...] [+short] [+trace]"
        );
        assert_eq!(usage("whois"), "Usage: whois <domain>");
    }
}
