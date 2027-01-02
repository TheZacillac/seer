//! Parser for .it domains (NIC.it format).
//!
//! NIC.it uses a section-based format. Nameservers appear under a
//! `Nameservers` header (no colon) with indented values on subsequent lines.
//!
//! Example NIC.it response:
//! ```text
//! Domain:             google.it
//! Status:             ok
//! Signed:             no
//! Created:            1999-12-10 00:00:00
//! Last Update:        2025-05-07 00:52:22
//! Expire Date:        2026-04-21
//!
//! Registrant
//!   Organization:     Example Corp
//!   ...
//!
//! Registrar
//!   Organization:     MarkMonitor International Limited
//!   Name:             MARKMONITOR-REG
//!   ...
//!
//! Nameservers
//!   ns1.google.com
//!   ns2.google.com
//! ```

use super::{extract_field, push_bounded, MAX_NAMESERVERS, MAX_STATUSES};
use crate::whois::parse_date;
use crate::whois::parser::{clean_nameserver, WhoisResponse};

static_regex! {
    DOMAIN_PATTERN = r"(?i)^Domain:\s*(.+)$";
    STATUS_PATTERN = r"(?i)^Status:\s*(.+)$";
    CREATED_PATTERN = r"(?i)^Created:\s*(.+)$";
    EXPIRE_PATTERN = r"(?i)^Expire Date:\s*(.+)$";
    LAST_UPDATE_PATTERN = r"(?i)^Last Update:\s*(.+)$";
    SIGNED_PATTERN = r"(?i)^Signed:\s*(.+)$";

    /// Section headers (no colon)
    REGISTRANT_SECTION = r"(?i)^Registrant\s*$";
    ADMIN_SECTION = r"(?i)^Admin Contact\s*$";
    TECH_SECTION = r"(?i)^Technical Contacts\s*$";
    REGISTRAR_SECTION = r"(?i)^Registrar\s*$";
    NAMESERVERS_SECTION = r"(?i)^Nameservers\s*$";
}

/// TLDs this parser handles.
pub(super) const TLDS: &[&str] = &["it"];

/// Parses .it domains using the NIC.it format.
pub(super) fn parse(domain: &str, server: &str, raw: &str) -> WhoisResponse {
    let mut registrant_org = None;
    let mut registrar = None;
    let mut creation_date = None;
    let mut expiration_date = None;
    let mut updated_date = None;
    let mut nameservers = Vec::new();
    let mut status = Vec::new();
    let mut dnssec = None;
    let mut admin_name = None;
    let mut admin_org = None;
    let mut tech_name = None;
    let mut tech_org = None;

    #[derive(Clone, Copy)]
    enum Section {
        None,
        Registrant,
        Admin,
        Tech,
        Registrar,
        Nameservers,
    }

    let mut current_section = Section::None;

    for line in raw.lines() {
        let trimmed = line.trim();

        // Top-level inline fields (not indented)
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some(caps) = STATUS_PATTERN.captures(trimmed) {
                if let Some(m) = caps.get(1) {
                    let s = m.as_str().trim().to_string();
                    push_bounded(&mut status, s, MAX_STATUSES);
                }
                current_section = Section::None;
                continue;
            }
            if let Some(caps) = CREATED_PATTERN.captures(trimmed) {
                if creation_date.is_none() {
                    if let Some(m) = caps.get(1) {
                        creation_date = parse_date(m.as_str());
                    }
                }
                current_section = Section::None;
                continue;
            }
            if let Some(caps) = EXPIRE_PATTERN.captures(trimmed) {
                if expiration_date.is_none() {
                    if let Some(m) = caps.get(1) {
                        expiration_date = parse_date(m.as_str());
                    }
                }
                current_section = Section::None;
                continue;
            }
            if let Some(caps) = LAST_UPDATE_PATTERN.captures(trimmed) {
                if updated_date.is_none() {
                    if let Some(m) = caps.get(1) {
                        updated_date = parse_date(m.as_str());
                    }
                }
                current_section = Section::None;
                continue;
            }
            if let Some(caps) = SIGNED_PATTERN.captures(trimmed) {
                if let Some(m) = caps.get(1) {
                    let val = m.as_str().trim();
                    dnssec = Some(if val.eq_ignore_ascii_case("yes") {
                        "signedDelegation".to_string()
                    } else {
                        "unsigned".to_string()
                    });
                }
                current_section = Section::None;
                continue;
            }
            if DOMAIN_PATTERN.is_match(trimmed) {
                current_section = Section::None;
                continue;
            }

            // Check section headers
            if REGISTRANT_SECTION.is_match(trimmed) {
                current_section = Section::Registrant;
                continue;
            } else if ADMIN_SECTION.is_match(trimmed) {
                current_section = Section::Admin;
                continue;
            } else if TECH_SECTION.is_match(trimmed) {
                current_section = Section::Tech;
                continue;
            } else if REGISTRAR_SECTION.is_match(trimmed) {
                current_section = Section::Registrar;
                continue;
            } else if NAMESERVERS_SECTION.is_match(trimmed) {
                current_section = Section::Nameservers;
                continue;
            }

            // Any other non-indented non-empty line ends the section
            if !trimmed.is_empty() {
                current_section = Section::None;
            }
            continue;
        }

        // Indented content within sections
        if trimmed.is_empty() {
            continue;
        }

        match current_section {
            Section::Nameservers => {
                let ns = trimmed.to_lowercase();
                if let Some(ns) = clean_nameserver(&ns) {
                    push_bounded(&mut nameservers, ns, MAX_NAMESERVERS);
                }
            }
            Section::Registrant => {
                if let Some(val) = extract_field(trimmed, "Organization") {
                    if registrant_org.is_none() {
                        registrant_org = Some(val);
                    }
                }
            }
            Section::Admin => {
                if let Some(val) = extract_field(trimmed, "Name") {
                    if admin_name.is_none() {
                        admin_name = Some(val);
                    }
                } else if let Some(val) = extract_field(trimmed, "Organization") {
                    if admin_org.is_none() {
                        admin_org = Some(val);
                    }
                }
            }
            Section::Tech => {
                if let Some(val) = extract_field(trimmed, "Name") {
                    if tech_name.is_none() {
                        tech_name = Some(val);
                    }
                } else if let Some(val) = extract_field(trimmed, "Organization") {
                    if tech_org.is_none() {
                        tech_org = Some(val);
                    }
                }
            }
            Section::Registrar => {
                if let Some(val) = extract_field(trimmed, "Organization") {
                    if registrar.is_none() {
                        registrar = Some(val);
                    }
                }
            }
            _ => {}
        }
    }

    WhoisResponse {
        domain: domain.to_string(),
        registrar,
        registrant: registrant_org.clone(),
        organization: registrant_org,
        admin_name,
        admin_organization: admin_org,
        tech_name,
        tech_organization: tech_org,
        creation_date,
        expiration_date,
        updated_date,
        nameservers,
        status,
        dnssec,
        whois_server: server.to_string(),
        raw_response: raw.to_string(),
        // registrant_country is not inferred from the TLD: .it accepts EU/EEA
        // holders (e.g. an Irish company), and a "no match" body must not
        // report one.
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dates::UtcFields as _;

    const SAMPLE_NIC_IT_RESPONSE: &str = r#"*********************************************************************
* Please note that the following result could be a subgroup of      *
* the data contained in the database.                               *
*                                                                   *
* Additional information can be visualized at:                      *
* http://web-whois.nic.it                                           *
*********************************************************************

Domain:             google.it
Status:             ok
Signed:             no
Created:            1999-12-10 00:00:00
Last Update:        2025-05-07 00:52:22
Expire Date:        2026-04-21

Registrant
  Organization:     Google Ireland Holdings Unlimited Company
  Address:          70 Sir John Rogerson's Quay
                    Dublin
                    2
                    Dublin
                    IE
  Created:          2018-03-02 19:04:02
  Last Update:      2018-03-02 19:04:02

Admin Contact
  Name:             Colm Buckley
  Organization:     Google LLC

Technical Contacts
  Name:             Domain Administrator
  Organization:     Google LLC

Registrar
  Organization:     MarkMonitor International Limited
  Name:             MARKMONITOR-REG
  Web:              https://www.markmonitor.com/
  DNSSEC:           no


Nameservers
  ns1.google.com
  ns2.google.com
  ns3.google.com
  ns4.google.com"#;

    #[test]
    fn test_nic_it_nameservers() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);

        assert_eq!(result.nameservers.len(), 4);
        assert!(result.nameservers.contains(&"ns1.google.com".to_string()));
        assert!(result.nameservers.contains(&"ns2.google.com".to_string()));
        assert!(result.nameservers.contains(&"ns3.google.com".to_string()));
        assert!(result.nameservers.contains(&"ns4.google.com".to_string()));
    }

    #[test]
    fn test_nic_it_registrant() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);

        assert_eq!(result.domain, "google.it");
        assert_eq!(
            result.registrant,
            Some("Google Ireland Holdings Unlimited Company".to_string())
        );
        assert_eq!(
            result.registrar,
            Some("MarkMonitor International Limited".to_string())
        );
    }

    #[test]
    fn test_nic_it_dates() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);

        assert!(result.creation_date.is_some());
        let creation = result.creation_date.unwrap();
        assert_eq!(creation.year(), 1999);
        assert_eq!(creation.month(), 12);
        assert_eq!(creation.day(), 10);

        assert!(result.expiration_date.is_some());
        let expiry = result.expiration_date.unwrap();
        assert_eq!(expiry.year(), 2026);
        assert_eq!(expiry.month(), 4);
        assert_eq!(expiry.day(), 21);
    }

    #[test]
    fn test_nic_it_status_and_dnssec() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);

        assert!(result.status.contains(&"ok".to_string()));
        assert_eq!(result.dnssec, Some("unsigned".to_string()));
    }

    #[test]
    fn test_nic_it_contacts() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);

        assert_eq!(result.admin_name, Some("Colm Buckley".to_string()));
        assert_eq!(result.admin_organization, Some("Google LLC".to_string()));
        assert_eq!(result.tech_name, Some("Domain Administrator".to_string()));
        assert_eq!(result.tech_organization, Some("Google LLC".to_string()));
    }

    /// The registrant's country is not inferred from the TLD: .it accepts
    /// EU/EEA holders, like the Irish company in the fixture.
    #[test]
    fn test_nic_it_registrant_country_not_hardcoded() {
        let result = parse("google.it", "whois.nic.it", SAMPLE_NIC_IT_RESPONSE);
        assert_eq!(result.registrant_country, None);
    }
}
