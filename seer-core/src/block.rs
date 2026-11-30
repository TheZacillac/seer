//! Registry-level brand blocks: names nobody can register.
//!
//! The Brand Safety Alliance's GlobalBlock takes a trademark's label off
//! the market across several hundred TLDs; GlobalBlock+ adds its homoglyph
//! variants. A blocked name is not a registration — it has no registrar,
//! dates or nameservers, and the registry's RDAP answers 404 for it — but
//! it is not available either. Read as an ordinary "no such domain" it
//! becomes "available, high confidence", which is wrong in the one way an
//! availability check must never be.
//!
//! Registries say so in two places, both read here:
//!
//! - WHOIS: `This name subscribes to the GlobalBlock+ product and is not
//!   available for registration.` (BSA's FAQ words it `… the GlobalBlock /
//!   GlobalBlock+ product; therefore, …`.)
//! - RDAP: a `Blocked Domain` notice inside the 404 body, `This name has
//!   been blocked by a GlobalBlock+ service.`
//!
//! [`detect`] matches the phrase around the product name, never the bare
//! word: a domain called `globalblock.example` echoes its own name in every
//! reply. The registries BSA calls "specialized" (`.de`, `.cn`) protect a
//! name by other means and publish no such notice; those are not detected.

use serde::{Deserialize, Serialize};

/// Which blocking product holds a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockProgram {
    /// BSA GlobalBlock: the exact label.
    #[serde(rename = "globalblock")]
    GlobalBlock,
    /// BSA GlobalBlock+: the label and its homoglyph variants.
    #[serde(rename = "globalblock-plus")]
    GlobalBlockPlus,
    /// A registry notice that names both products without saying which
    /// (`the GlobalBlock / GlobalBlock+ product`).
    #[serde(rename = "globalblock-unspecified")]
    GlobalBlockUnspecified,
}

impl BlockProgram {
    /// The product name for display.
    pub fn label(self) -> &'static str {
        match self {
            BlockProgram::GlobalBlock => "GlobalBlock",
            BlockProgram::GlobalBlockPlus => "GlobalBlock+",
            BlockProgram::GlobalBlockUnspecified => "GlobalBlock or GlobalBlock+",
        }
    }

    /// The label as a registry writes it in a notice — the form [`detect`]
    /// reads back, used to carry a block through an RDAP error message.
    pub(crate) fn notice(self) -> &'static str {
        match self {
            BlockProgram::GlobalBlock => "blocked by a GlobalBlock service",
            BlockProgram::GlobalBlockPlus => "blocked by a GlobalBlock+ service",
            BlockProgram::GlobalBlockUnspecified => {
                "blocked by a GlobalBlock / GlobalBlock+ service"
            }
        }
    }
}

/// A registry-level block on a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBlock {
    pub program: BlockProgram,
    /// Where the registry said so: `whois` or `rdap`.
    pub source: String,
}

impl RegistryBlock {
    pub(crate) fn new(program: BlockProgram, source: &str) -> Self {
        Self {
            program,
            source: source.to_string(),
        }
    }

    /// One sentence for a details line.
    pub fn describe(&self) -> String {
        format!(
            "Blocked by BSA {}: not registered, and not available for registration",
            self.program.label()
        )
    }
}

/// The words that lead up to the product name in a block notice, lowercase.
/// One table for WHOIS and RDAP wording.
const LEAD_INS: &[&str] = &[
    "subscribes to the ", // WHOIS: "This name subscribes to the GlobalBlock+ product"
    "blocked by a ",      // RDAP: "has been blocked by a GlobalBlock+ service"
    "blocked by the ",
];

const PRODUCT: &str = "globalblock";

/// Finds a GlobalBlock notice in registry text (a WHOIS body, an RDAP
/// notice). Pure; case-insensitive.
pub fn detect(text: &str) -> Option<BlockProgram> {
    let text = text.to_ascii_lowercase();
    LEAD_INS.iter().find_map(|lead_in| {
        let mut from = 0;
        while let Some(at) = text[from..].find(lead_in) {
            let after = from + at + lead_in.len();
            if let Some(rest) = text[after..].strip_prefix(PRODUCT) {
                return Some(program_named(rest));
            }
            from = after;
        }
        None
    })
}

/// Reads which product a notice names from the text right after the first
/// `globalblock`.
fn program_named(rest: &str) -> BlockProgram {
    if rest.starts_with('+') {
        return BlockProgram::GlobalBlockPlus;
    }
    // "GlobalBlock / GlobalBlock+": both named, neither chosen.
    let alternative = rest
        .trim_start()
        .strip_prefix('/')
        .or_else(|| rest.trim_start().strip_prefix("or "))
        .map(str::trim_start);
    match alternative {
        Some(other) if other.starts_with("globalblock+") => BlockProgram::GlobalBlockUnspecified,
        _ => BlockProgram::GlobalBlock,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_wordings_are_detected() {
        // GoDaddy Registry WHOIS, as served for a blocked .work name.
        let whois = "Domain Name: microsoft.work\n\
            >>> This name is not available for registration.\n\
            >>> This name subscribes to the GlobalBlock+ product and is not available for registration.\n";
        assert_eq!(detect(whois), Some(BlockProgram::GlobalBlockPlus));
        // The same registry's RDAP 404 notice.
        assert_eq!(
            detect("This name has been blocked by a GlobalBlock+ service."),
            Some(BlockProgram::GlobalBlockPlus)
        );
        // The plain product.
        assert_eq!(
            detect("This name subscribes to the GlobalBlock product; therefore, this name is not available for registration."),
            Some(BlockProgram::GlobalBlock)
        );
        assert_eq!(
            detect("this name has been BLOCKED BY A GLOBALBLOCK service"),
            Some(BlockProgram::GlobalBlock)
        );
        // BSA's FAQ wording names both.
        assert_eq!(
            detect("This name subscribes to the GlobalBlock / GlobalBlock+ product; therefore, this name is not available for registration."),
            Some(BlockProgram::GlobalBlockUnspecified)
        );
    }

    /// The bare word proves nothing: it is in every reply about a domain
    /// that has it in its name.
    #[test]
    fn the_product_name_alone_is_not_a_block() {
        for text in [
            "Domain Name: globalblock.luxe\nRegistrar: Example Registrar",
            "No Data Found",
            "Registrant Organization: GlobalBlock+ Fan Club",
            "This name subscribes to the DPML product",
            "blocked by a firewall; see globalblock.co",
            "",
        ] {
            assert_eq!(detect(text), None, "{text:?}");
        }
    }

    /// A lead-in that is not followed by the product does not hide a later
    /// one that is.
    #[test]
    fn a_later_notice_is_still_found() {
        assert_eq!(
            detect("blocked by a policy. This name has been blocked by a GlobalBlock service."),
            Some(BlockProgram::GlobalBlock)
        );
    }

    #[test]
    fn the_notice_form_round_trips() {
        for program in [
            BlockProgram::GlobalBlock,
            BlockProgram::GlobalBlockPlus,
            BlockProgram::GlobalBlockUnspecified,
        ] {
            assert_eq!(detect(program.notice()), Some(program));
        }
        assert_eq!(
            serde_json::json!(BlockProgram::GlobalBlockPlus),
            "globalblock-plus"
        );
    }
}
