//! Domain status checking module
//!
//! Provides functionality to check the health of a domain including:
//! - HTTPS status code and page title, with the URL that answered after a
//!   redirect, and what plain HTTP answers (asked every time under a fixed
//!   3 s budget, its redirect not followed)
//! - SSL certificate validity and expiration
//! - Domain registration expiration
//! - DNS resolution (A, AAAA, CNAME, NS)
//!
//! Every check is single-attempt by design (see `client.rs`), and every
//! outbound connection goes through the SSRF guards in [`crate::net`].

mod client;
mod types;

pub use client::StatusClient;
pub use types::{
    CertificateInfo, DnsResolution, DomainExpiration, PlainHttp, StatusError, StatusResponse,
};
