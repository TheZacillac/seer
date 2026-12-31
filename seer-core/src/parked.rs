//! What a domain is being used for: parked, for sale, redirecting, or
//! serving content of its own.
//!
//! [`ParkingChecker::check`] reads three signals and reports which fired:
//!
//! - the delegation: nameservers under a parking service
//!   ([`PARKING_NAMESERVERS`]);
//! - where the web address leads: a redirect that ends on a domain
//!   marketplace ([`MARKETPLACES`]) or on another registrable domain;
//! - the page: wording a parking or for-sale lander uses
//!   ([`FOR_SALE_PHRASES`], [`PARKED_PHRASES`]).
//!
//! One guarded GET is made (`https://`, then `http://` when HTTPS did not
//! answer: parking landers are often plain HTTP). The verdict is a
//! classification, not proof: a live page quoting "this domain is for
//! sale" reads as for sale. Every signal is listed in
//! [`ParkedReport::evidence`] so the verdict can be checked.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::SeerConfig;
use crate::dns::{DnsResolver, RecordType};
use crate::error::Result;
use crate::http::{FetchedResponse, GuardedFetcher};
use crate::psl::registrable_domain;
use crate::routing::role_hosts;
use crate::validation::normalize_host;

/// The page text read for the phrase match.
const MAX_BODY: usize = 128 * 1024;

/// Nameserver suffixes of parking and aftermarket services. A registrar's
/// default nameservers are not here: they also serve live sites.
pub const PARKING_NAMESERVERS: &[(&str, &str)] = &[
    ("above.com", "Above.com"),
    ("afternic.com", "Afternic"),
    ("bodis.com", "Bodis"),
    ("cashparking.com", "GoDaddy CashParking"),
    ("dan.com", "Dan.com"),
    ("dns-parking.com", "Hostinger parking"),
    ("domainparking.ru", "Reg.ru parking"),
    ("hugedomains.com", "HugeDomains"),
    ("parkingcrew.net", "ParkingCrew"),
    ("parklogic.com", "ParkLogic"),
    ("sedoparking.com", "Sedo"),
    ("undeveloped.com", "Undeveloped"),
    ("uniregistrymarket.link", "Uniregistry Market"),
];

/// Registrable domains of domain marketplaces: a redirect that ends on one
/// offers the name for sale.
pub const MARKETPLACES: &[(&str, &str)] = &[
    ("afternic.com", "Afternic"),
    ("atom.com", "Atom"),
    ("brandbucket.com", "BrandBucket"),
    ("dan.com", "Dan.com"),
    ("domainmarket.com", "DomainMarket"),
    ("hugedomains.com", "HugeDomains"),
    ("sav.com", "Sav"),
    ("sedo.com", "Sedo"),
    ("squadhelp.com", "Squadhelp"),
    ("undeveloped.com", "Undeveloped"),
];

/// Lowercase page wording that offers the domain for sale. Each names the
/// domain: a bare "make an offer" is on any shop listing.
pub const FOR_SALE_PHRASES: &[&str] = &[
    "buy this domain",
    "domain is available for purchase",
    "domain is for sale",
    "domain name is available for purchase",
    "domain name is for sale",
    "make an offer on this domain",
    "this domain may be for sale",
    "purchase this domain",
];

/// Lowercase page wording of a parking lander (not "domain parking": every
/// registrar's product page says it).
pub const PARKED_PHRASES: &[&str] = &[
    "domain is parked",
    "parked free, courtesy of",
    "this domain has been registered",
    "this page is parked",
    "sedoparking",
    "parkingcrew",
];

/// What the domain is being used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiteUse {
    /// Offered for sale: a marketplace redirect or for-sale wording.
    ForSale,
    /// A parking lander or parking nameservers.
    Parked,
    /// The web address leads to another registrable domain.
    Redirect,
    /// A page of its own answered.
    Live,
    /// The web server answered with an error status.
    Error,
    /// No web address, or nothing answered on it.
    NoWeb,
}

impl SiteUse {
    /// The label reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            SiteUse::ForSale => "for sale",
            SiteUse::Parked => "parked",
            SiteUse::Redirect => "redirect",
            SiteUse::Live => "live",
            SiteUse::Error => "error",
            SiteUse::NoWeb => "no web",
        }
    }
}

/// The classification of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedReport {
    pub domain: String,
    #[serde(rename = "use")]
    pub site_use: SiteUse,
    /// Each signal behind the verdict, most decisive first.
    pub evidence: Vec<String>,
    pub nameservers: Vec<String>,
    /// The URL that finally answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The page's `<title>`, trimmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// What the web address answered, reduced to what the classifier reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Page {
    pub final_url: String,
    pub status: u16,
    pub body: String,
}

impl From<FetchedResponse> for Page {
    fn from(r: FetchedResponse) -> Self {
        Page {
            final_url: r.head.final_url,
            status: r.head.status,
            body: r.body,
        }
    }
}

/// Classifies domains as parked, for sale, redirecting or live.
#[derive(Debug, Clone)]
pub struct ParkingChecker {
    dns: DnsResolver,
    timeout: Duration,
}

impl Default for ParkingChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl ParkingChecker {
    /// A checker with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A checker using the configured resolver and HTTP timeout.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            timeout: config.http_timeout(),
        }
    }

    /// Classifies `domain`.
    ///
    /// # Errors
    /// Only for a domain that fails normalization; a lookup or fetch that
    /// fails is part of the verdict (`no web`).
    pub async fn check(&self, domain: &str) -> Result<ParkedReport> {
        let host = normalize_host(domain)?;
        let zone = registrable_domain(&host).unwrap_or(&host).to_string();
        let fetcher = GuardedFetcher::new()
            .with_timeout(self.timeout)
            .with_max_body(MAX_BODY);
        let (ns, page) = tokio::join!(self.dns.resolve(&zone, RecordType::NS, None), async {
            match fetcher.get(&format!("https://{host}/")).await {
                Ok(page) => Some(Page::from(page)),
                // Another scheme, not the same request again.
                Err(_) => fetcher
                    .get(&format!("http://{host}/"))
                    .await
                    .ok()
                    .map(Page::from),
            }
        });
        let nameservers = ns.map(|records| role_hosts(&records)).unwrap_or_default();
        Ok(classify(&host, nameservers, page.as_ref()))
    }
}

/// The table entry whose domain `host` is, or is under.
fn table_match(table: &'static [(&str, &str)], host: &str) -> Option<&'static str> {
    let host = crate::dns::dns_name_key(host);
    table
        .iter()
        .find(|(suffix, _)| crate::dns::in_zone(&host, suffix))
        .map(|(_, name)| *name)
}

/// The text of the first `<title>` in `body`, whitespace collapsed and
/// capped.
pub(crate) fn page_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title: String = body
        .get(start..end)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let title: String = title.chars().take(120).collect();
    (!title.is_empty()).then_some(title)
}

/// The verdict for `host` from its nameservers and what its web address
/// answered. Pure.
pub(crate) fn classify(host: &str, nameservers: Vec<String>, page: Option<&Page>) -> ParkedReport {
    let mut for_sale: Vec<String> = Vec::new();
    let mut parked: Vec<String> = Vec::new();
    let mut redirect: Option<String> = None;

    for ns in &nameservers {
        if let Some(service) = table_match(PARKING_NAMESERVERS, ns) {
            parked.push(format!("Nameserver {ns} belongs to {service}."));
            break;
        }
    }

    let final_host = page.and_then(|p| {
        url::Url::parse(&p.final_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    });
    if let (Some(page), Some(final_host)) = (page, final_host.as_deref()) {
        if let Some(market) = table_match(MARKETPLACES, final_host) {
            for_sale.push(format!(
                "The web address redirects to {market} ({final_host})."
            ));
        } else if registrable_domain(final_host) != registrable_domain(host) {
            redirect = Some(format!("The web address redirects to {final_host}."));
        }
        let text = page.body.to_ascii_lowercase();
        if let Some(phrase) = FOR_SALE_PHRASES.iter().find(|p| text.contains(**p)) {
            for_sale.push(format!("The page says \"{phrase}\"."));
        }
        if let Some(phrase) = PARKED_PHRASES.iter().find(|p| text.contains(**p)) {
            parked.push(format!("The page says \"{phrase}\"."));
        }
    }

    let status = page.map(|p| p.status);
    let (site_use, evidence) = if !for_sale.is_empty() {
        for_sale.extend(parked);
        (SiteUse::ForSale, for_sale)
    } else if !parked.is_empty() {
        (SiteUse::Parked, parked)
    } else if let Some(reason) = redirect {
        (SiteUse::Redirect, vec![reason])
    } else {
        match status {
            None => (
                SiteUse::NoWeb,
                vec!["Nothing answered on the web address.".to_string()],
            ),
            Some(code) if code >= 400 => (
                SiteUse::Error,
                vec![format!("The web server answered HTTP {code}.")],
            ),
            Some(code) => (
                SiteUse::Live,
                vec![format!(
                    "The web server answered HTTP {code} with no parking or for-sale signal."
                )],
            ),
        }
    };

    ParkedReport {
        domain: host.to_string(),
        site_use,
        evidence,
        nameservers,
        final_url: page.map(|p| p.final_url.clone()),
        status,
        title: page.and_then(|p| page_title(&p.body)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str, status: u16, body: &str) -> Page {
        Page {
            final_url: url.into(),
            status,
            body: body.into(),
        }
    }

    fn ns(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn the_tables_are_lowercase_and_sorted_by_domain() {
        for table in [PARKING_NAMESERVERS, MARKETPLACES] {
            assert!(table.windows(2).all(|w| w[0].0 < w[1].0));
            assert!(table.iter().all(|(d, _)| *d == d.to_ascii_lowercase()));
        }
        for phrase in FOR_SALE_PHRASES.iter().chain(PARKED_PHRASES) {
            assert_eq!(*phrase, phrase.to_ascii_lowercase());
        }
    }

    #[test]
    fn generic_shop_and_registrar_wording_is_not_a_lander() {
        for body in [
            "<title>Bikes</title><button>Make an offer</button>",
            "<title>Registrar</title><a href=/parking>Domain parking</a>",
            "The print edition is available for purchase",
        ] {
            let r = classify(
                "shop.test",
                vec![],
                Some(&page("https://shop.test/", 200, body)),
            );
            assert_eq!(r.site_use, SiteUse::Live, "{body}");
        }
        let lander = page("https://idle.test/", 200, "Make an offer on this domain");
        assert_eq!(
            classify("idle.test", vec![], Some(&lander)).site_use,
            SiteUse::ForSale
        );
    }

    #[test]
    fn a_suffix_matches_only_a_whole_label() {
        assert_eq!(
            table_match(PARKING_NAMESERVERS, "ns1.sedoparking.com."),
            Some("Sedo")
        );
        assert_eq!(table_match(MARKETPLACES, "SEDO.com"), Some("Sedo"));
        assert_eq!(table_match(MARKETPLACES, "notsedo.com"), None);
        assert_eq!(table_match(MARKETPLACES, "sedo.com.attacker.test"), None);
    }

    #[test]
    fn parking_nameservers_alone_mean_parked() {
        let r = classify(
            "idle.test",
            ns(&["ns1.parkingcrew.net", "ns2.parkingcrew.net"]),
            None,
        );
        assert_eq!(r.site_use, SiteUse::Parked);
        assert_eq!(r.evidence.len(), 1);
    }

    #[test]
    fn for_sale_outranks_parked_and_keeps_both_reasons() {
        let p = page(
            "https://sedo.com/search/details/?domain=idle.test",
            200,
            "<html><title>\n idle.test  is for sale </title>Buy this domain today</html>",
        );
        let r = classify("idle.test", ns(&["ns1.sedoparking.com"]), Some(&p));
        assert_eq!(r.site_use, SiteUse::ForSale);
        assert_eq!(r.evidence.len(), 3, "{:?}", r.evidence);
        assert_eq!(r.title.as_deref(), Some("idle.test is for sale"));
    }

    #[test]
    fn a_redirect_inside_the_domain_is_not_a_redirect() {
        let own = page(
            "https://www.shop.test/home",
            200,
            "<title>Shop</title>welcome",
        );
        assert_eq!(
            classify("shop.test", ns(&["ns1.dns.test"]), Some(&own)).site_use,
            SiteUse::Live
        );
        let away = page("https://brand.example/", 200, "welcome");
        let r = classify("shop.test", vec![], Some(&away));
        assert_eq!(r.site_use, SiteUse::Redirect);
        assert_eq!(
            r.evidence,
            vec!["The web address redirects to brand.example."]
        );
    }

    #[test]
    fn errors_and_silence_are_their_own_verdicts() {
        let gone = page("https://x.test/", 503, "");
        assert_eq!(
            classify("x.test", vec![], Some(&gone)).site_use,
            SiteUse::Error
        );
        let none = classify("x.test", vec![], None);
        assert_eq!(none.site_use, SiteUse::NoWeb);
        assert_eq!(none.status, None);
    }

    #[test]
    fn a_title_is_capped_and_an_empty_one_dropped() {
        assert_eq!(page_title("<TITLE></TITLE>"), None);
        assert_eq!(page_title("no title here"), None);
        let long = format!("<title>{}</title>", "a".repeat(500));
        assert_eq!(page_title(&long).unwrap().len(), 120);
    }
}
