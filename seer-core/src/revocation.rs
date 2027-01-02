//! Whether a certificate has been revoked: OCSP (RFC 6960) when the
//! certificate names a responder, else its CRL (RFC 5280).
//!
//! Some CAs (Let's Encrypt since 2025) no longer run OCSP and publish only
//! CRLs, so both are needed. Every answer is checked before it is believed:
//!
//! - The issuer is the certificate the server sent whose subject is the
//!   leaf's issuer (of several, the one the leaf verifies under); before
//!   any answer is read, the leaf must verify under
//!   its key (so a look-alike "issuer" with the same name cannot vouch).
//!   Chain trust above the issuer is not checked: like `ssl`, this reports,
//!   it does not enforce (see `tls.rs`).
//! - A stapled or fetched OCSP response must be signed by that issuer, or
//!   by a responder certificate the issuer signed for OCSP signing, must
//!   be current (`thisUpdate` not ahead of now by more than five minutes, a
//!   `nextUpdate` there and not passed), and must name the leaf by serial
//!   and by its issuer's name and key hashes (SHA-1 or SHA-256 CertIDs; any
//!   other hash is not read).
//! - A CRL is checked by rustls-webpki, which verifies the leaf against
//!   the issuer and the CRL's signature, scope and expiry together.
//!
//! What cannot be settled — no responder and no CRL, no issuer certificate
//! from the server, a failed fetch, a response that does not verify — is
//! [`RevocationStatus::Unknown`] with the reason: never a pass.
//!
//! Fetches go through `http::GuardedFetcher` (the one URL policy, SSRF guards,
//! pinned addresses) and send only the certificate's serial and issuer
//! hashes, which are public. No retry: one responder, then the CRL.

use std::time::Duration;

use aws_lc_rs::digest;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, UnixTime};
use serde::{Deserialize, Serialize};
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy,
};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::http::GuardedFetcher;

/// The OCSP access method in Authority Information Access.
const OID_AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
/// id-pkix-ocsp-basic, the only response type defined.
const OID_OCSP_BASIC: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
/// id-kp-OCSPSigning, required of a delegated responder (RFC 6960 §4.2.2.2).
const EKU_OCSP_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
/// id-sha1, the CertID hash every responder accepts (RFC 5019 §2.1.1).
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
/// id-sha256, the other CertID hash seen in staples.
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// Cap on a downloaded CRL. Sharded CRLs (Let's Encrypt) are small; one
/// unsharded CA-wide list can run to several megabytes.
const MAX_CRL_BYTES: usize = 16 * 1024 * 1024;
/// Cap on an OCSP response.
const MAX_OCSP_BYTES: usize = 64 * 1024;

/// Where the verdict came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationSource {
    /// The OCSP response the server stapled to its handshake.
    StapledOcsp,
    /// The CA's OCSP responder.
    Ocsp,
    /// The CA's certificate revocation list.
    Crl,
}

impl RevocationSource {
    /// How reports name the source.
    pub fn label(self) -> &'static str {
        match self {
            Self::StapledOcsp => "the stapled OCSP response",
            Self::Ocsp => "the CA's OCSP responder",
            Self::Crl => "the CRL",
        }
    }
}

/// The revocation verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum RevocationStatus {
    /// A verified answer says the certificate is not revoked.
    Good { source: RevocationSource },
    /// A verified answer says the certificate is revoked.
    Revoked {
        source: RevocationSource,
        /// The reason the CA gave, when it gave one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Nothing verified either way.
    Unknown { reason: String },
}

/// What the leaf names for revocation checking.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pointers {
    ocsp: Vec<String>,
    crl: Vec<String>,
}

fn pointers(leaf: &X509Certificate<'_>) -> Pointers {
    let mut out = Pointers::default();
    let web = |uri: &str| uri.starts_with("http://") || uri.starts_with("https://");
    for ext in leaf.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for desc in aia.iter() {
                    if let (true, GeneralName::URI(uri)) = (
                        desc.access_method.to_id_string() == OID_AD_OCSP,
                        &desc.access_location,
                    ) {
                        if web(uri) {
                            out.ocsp.push(uri.to_string());
                        }
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(points) => {
                for point in points.iter() {
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point
                    {
                        for name in names {
                            if let GeneralName::URI(uri) = name {
                                if web(uri) {
                                    out.crl.push(uri.to_string());
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Checks `leaf` against its `issuer` (`None` when the server sent no
/// certificate for it). A `stapled` OCSP response is tried first; then the
/// leaf's first OCSP responder; then its first CRL.
pub(crate) async fn check(
    fetcher: &GuardedFetcher,
    leaf: &CertificateDer<'_>,
    issuer: Option<&CertificateDer<'_>>,
    stapled: Option<&[u8]>,
    timeout: Duration,
) -> RevocationStatus {
    let unknown = |reason: &str| RevocationStatus::Unknown {
        reason: reason.to_string(),
    };
    let Ok((_, parsed)) = X509Certificate::from_der(leaf) else {
        return unknown("the certificate could not be parsed");
    };
    let Some(issuer) = issuer else {
        return unknown("the server did not send the issuer's certificate");
    };
    let Ok((_, parsed_issuer)) = X509Certificate::from_der(issuer) else {
        return unknown("the issuer's certificate could not be parsed");
    };
    let now = UnixTime::now();
    // The CRL path checks this itself; OCSP must not trust the issuer by name.
    // Only the signature: an expired leaf can still be a revoked one.
    if !verifies(
        issuer,
        parsed.tbs_certificate.as_ref(),
        &parsed.signature_value.data,
    ) {
        return unknown("the certificate does not verify under the issuer sent");
    }
    let mut reasons = Vec::new();

    if let Some(response) = stapled {
        match ocsp_status(response, &parsed, &parsed_issuer, issuer, now) {
            Ok(status) => return status.with_source(RevocationSource::StapledOcsp),
            Err(e) => reasons.push(format!("stapled OCSP: {e}")),
        }
    }
    let found = pointers(&parsed);
    if let Some(url) = found.ocsp.first() {
        match fetch_ocsp(fetcher, url, &parsed, &parsed_issuer, timeout).await {
            Ok(response) => match ocsp_status(&response, &parsed, &parsed_issuer, issuer, now) {
                Ok(status) => return status.with_source(RevocationSource::Ocsp),
                Err(e) => reasons.push(format!("OCSP: {e}")),
            },
            Err(e) => reasons.push(format!("OCSP: {e}")),
        }
    }
    if let Some(url) = found.crl.first() {
        let fetched = fetcher
            .clone()
            .with_max_body(MAX_CRL_BYTES)
            .with_timeout(timeout)
            .get_bytes(url)
            .await;
        match fetched {
            Ok((head, body)) if head.status == 200 => match crl_status(&body, leaf, issuer, now) {
                Ok(status) => return status.with_source(RevocationSource::Crl),
                Err(e) => reasons.push(format!("CRL: {e}")),
            },
            Ok((head, _)) => reasons.push(format!("CRL: HTTP {}", head.status)),
            Err(e) => reasons.push(format!("CRL: {}", e.sanitized_message())),
        }
    }
    if found.ocsp.is_empty() && found.crl.is_empty() && stapled.is_none() {
        return unknown("the certificate names no OCSP responder and no CRL");
    }
    RevocationStatus::Unknown {
        reason: reasons.join("; "),
    }
}

/// [`check`] for a chain as the server presented it: the issuer is the
/// sent certificate whose subject is the leaf's issuer ([`issuer_of`]).
pub(crate) async fn check_presented(
    fetcher: &GuardedFetcher,
    presented: &crate::tls::PresentedChain,
    timeout: Duration,
) -> RevocationStatus {
    let issuer = issuer_of(&presented.leaf, &presented.intermediates);
    check(
        fetcher,
        &presented.leaf,
        issuer,
        presented.ocsp_response.as_deref(),
        timeout,
    )
    .await
}

/// The sent certificate whose subject is `leaf`'s issuer: of several (a CA
/// key rollover under one name), the one the leaf verifies under, else the
/// first. Pure.
fn issuer_of<'a>(
    leaf: &[u8],
    intermediates: &'a [CertificateDer<'static>],
) -> Option<&'a CertificateDer<'static>> {
    let (_, parsed) = X509Certificate::from_der(leaf).ok()?;
    let named: Vec<&CertificateDer<'static>> = intermediates
        .iter()
        .filter(|cert| {
            X509Certificate::from_der(cert)
                .is_ok_and(|(_, c)| c.subject().as_raw() == parsed.issuer().as_raw())
        })
        .collect();
    let tbs = parsed.tbs_certificate.as_ref();
    let signature = &parsed.signature_value.data;
    named
        .iter()
        .find(|cert| verifies(cert, tbs, signature))
        .or(named.first())
        .copied()
}

/// True when the leaf is its own issuer: there is no CA to ask.
pub(crate) fn is_self_issued(leaf: &CertificateDer<'_>) -> bool {
    X509Certificate::from_der(leaf).is_ok_and(|(_, c)| c.subject().as_raw() == c.issuer().as_raw())
}

/// A verdict before its source is known.
#[derive(Debug)]
enum Verdict {
    Good,
    Revoked(Option<String>),
}

impl Verdict {
    fn with_source(self, source: RevocationSource) -> RevocationStatus {
        match self {
            Self::Good => RevocationStatus::Good { source },
            Self::Revoked(reason) => RevocationStatus::Revoked { source, reason },
        }
    }
}

/// The CRL's verdict, through rustls-webpki: the leaf must chain to
/// `issuer`, and the CRL must be signed by it, cover the leaf and be
/// current. Pure.
fn crl_status(
    crl: &[u8],
    leaf: &CertificateDer<'_>,
    issuer: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<Verdict, String> {
    let list: CertRevocationList<'_> = BorrowedCertRevocationList::from_der(crl)
        .map_err(|e| format!("unreadable list ({e:?})"))?
        .into();
    let lists = [&list];
    let options = RevocationOptionsBuilder::new(&lists)
        .map_err(|_| "no list".to_string())?
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Deny)
        .with_expiration_policy(ExpirationPolicy::Enforce)
        .build();
    let anchor = webpki::anchor_from_trusted_cert(issuer).map_err(|e| format!("issuer ({e:?})"))?;
    let end = EndEntityCert::try_from(leaf).map_err(|e| format!("certificate ({e:?})"))?;
    match end.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        now,
        KeyUsage::server_auth(),
        Some(options),
        None,
    ) {
        Ok(_) => Ok(Verdict::Good),
        Err(webpki::Error::CertRevoked) => {
            // The reason code, read from the list the check just trusted.
            let reason = list
                .find_serial(raw_serial(leaf).unwrap_or_default())
                .ok()
                .flatten()
                .and_then(|entry| entry.reason_code)
                .map(|code| reason_name(code as u8));
            Ok(Verdict::Revoked(reason))
        }
        Err(webpki::Error::UnknownRevocationStatus) => {
            Err("the list does not cover this certificate".into())
        }
        Err(webpki::Error::CrlExpired { .. }) => Err("the list has expired".into()),
        Err(e) => Err(format!("did not verify ({e:?})")),
    }
}

fn raw_serial<'a>(leaf: &'a CertificateDer<'_>) -> Option<&'a [u8]> {
    X509Certificate::from_der(leaf)
        .ok()
        .map(|(_, c)| c.raw_serial())
}

// --- OCSP -----------------------------------------------------------------

/// One DER TLV.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// The issuer-name and issuer-key hashes of a CertID under `alg`. Pure.
fn cert_id_hashes(
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    alg: &'static digest::Algorithm,
) -> (Vec<u8>, Vec<u8>) {
    let hash = |data: &[u8]| digest::digest(alg, data).as_ref().to_vec();
    (
        hash(leaf.issuer().as_raw()),
        hash(&issuer.public_key().subject_public_key.data),
    )
}

/// The DER OCSPRequest for `leaf`: one CertID, no nonce (RFC 5019). Pure.
fn ocsp_request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Vec<u8> {
    let (name_hash, key_hash) = cert_id_hashes(leaf, issuer, &digest::SHA1_FOR_LEGACY_USE_ONLY);
    let algorithm = tlv(0x30, &[tlv(0x06, OID_SHA1), vec![0x05, 0x00]].concat());
    let cert_id = tlv(
        0x30,
        &[
            algorithm,
            tlv(0x04, &name_hash),
            tlv(0x04, &key_hash),
            tlv(0x02, leaf.raw_serial()),
        ]
        .concat(),
    );
    let request = tlv(0x30, &cert_id);
    let request_list = tlv(0x30, &request);
    let tbs = tlv(0x30, &request_list);
    tlv(0x30, &tbs)
}

/// Sends the request as an OCSP GET (RFC 6960 Appendix A.1): base64 of the
/// DER, percent-encoded, after the responder's URL.
async fn fetch_ocsp(
    fetcher: &GuardedFetcher,
    url: &str,
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(ocsp_request(leaf, issuer));
    let escaped = encoded
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let url = format!("{}/{escaped}", url.trim_end_matches('/'));
    let (head, body) = fetcher
        .clone()
        .with_max_body(MAX_OCSP_BYTES)
        .with_timeout(timeout)
        .get_bytes(&url)
        .await
        .map_err(|e| e.sanitized_message())?;
    if head.status != 200 {
        return Err(format!("HTTP {}", head.status));
    }
    Ok(body)
}

/// A minimal DER reader: one element at a time, bounds-checked.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The next element: (tag, content, whole TLV).
    fn next(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let input = self.0;
        let bad = || "malformed DER".to_string();
        let tag = *input.first().ok_or_else(bad)?;
        let first = *input.get(1).ok_or_else(bad)?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 4 {
                return Err(bad());
            }
            let bytes = input.get(2..2 + n).ok_or_else(bad)?;
            (
                bytes
                    .iter()
                    .fold(0usize, |acc, b| (acc << 8) | usize::from(*b)),
                2 + n,
            )
        };
        let end = header.checked_add(len).ok_or_else(bad)?;
        let whole = input.get(..end).ok_or_else(bad)?;
        self.0 = &input[end..];
        Ok((tag, &whole[header..], whole))
    }

    /// The next element, which must carry `tag`.
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        match self.next()? {
            (t, content, _) if t == tag => Ok(content),
            (t, _, _) => Err(format!("unexpected DER tag {t:#04x}")),
        }
    }

    /// The next element if it carries `tag`.
    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, String> {
        if self.0.first() == Some(&tag) {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A GeneralizedTime (`YYYYMMDDHHMMSS[.f]Z`) as Unix seconds. Pure.
fn generalized_time(content: &[u8]) -> Result<i64, String> {
    let text = std::str::from_utf8(content).map_err(|_| "bad time".to_string())?;
    let digits = text.get(..14).ok_or("bad time")?;
    let time = jiff::civil::DateTime::strptime("%Y%m%d%H%M%S", digits)
        .map_err(|_| "bad time".to_string())?;
    jiff::tz::Offset::UTC
        .to_timestamp(time)
        .map(|t| t.as_second())
        .map_err(|_| "bad time".to_string())
}

/// CRLReason names (RFC 5280 §5.3.1).
fn reason_name(code: u8) -> String {
    match code {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => "unknown reason",
    }
    .to_string()
}

/// True when `signature` over `message` verifies with `signer`'s key under
/// any algorithm rustls-webpki supports (each sound on its own).
fn verifies(signer: &CertificateDer<'_>, message: &[u8], signature: &[u8]) -> bool {
    let Ok(cert) = EndEntityCert::try_from(signer) else {
        return false;
    };
    webpki::ALL_VERIFICATION_ALGS
        .iter()
        .any(|alg| cert.verify_signature(*alg, message, signature).is_ok())
}

/// How far in the future an OCSP `thisUpdate` may lie: the responder's
/// clock and ours may differ a little.
const OCSP_CLOCK_SKEW_SECS: i64 = 5 * 60;

/// The verdict of a DER OCSP response for `leaf`: signed by the issuer or
/// by a responder the issuer certified for OCSP signing, current, and
/// naming the leaf's serial under its issuer's key. Pure.
fn ocsp_status(
    response: &[u8],
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    issuer_der: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<Verdict, String> {
    let mut outer = Der(Der(response).expect(0x30)?);
    let status = outer.expect(0x0A)?;
    if status != [0] {
        return Err(format!(
            "responder status {}",
            status.first().unwrap_or(&255)
        ));
    }
    let mut bytes = Der(Der(outer.expect(0xA0)?).expect(0x30)?);
    if bytes.expect(0x06)? != OID_OCSP_BASIC {
        return Err("not a basic OCSP response".into());
    }
    let mut basic = Der(Der(bytes.expect(0x04)?).expect(0x30)?);
    let (tag, tbs, tbs_whole) = basic.next()?;
    if tag != 0x30 {
        return Err("malformed response data".into());
    }
    basic.expect(0x30)?; // signatureAlgorithm: tried against every algorithm below
    let signature = basic.expect(0x03)?;
    let Some((0, signature)) = signature.split_first() else {
        return Err("malformed signature".into());
    };
    let mut signed = verifies(issuer_der, tbs_whole, signature);
    if !signed {
        if let Some(certs) = basic.optional(0xA0)? {
            let mut list = Der(Der(certs).expect(0x30)?);
            while !list.is_empty() {
                let (_, _, der) = list.next()?;
                let responder = CertificateDer::from(der);
                if certifies(
                    &responder,
                    issuer_der,
                    KeyUsage::required(EKU_OCSP_SIGNING),
                    now,
                ) && verifies(&responder, tbs_whole, signature)
                {
                    signed = true;
                    break;
                }
            }
        }
    }
    if !signed {
        return Err("the response's signature did not verify".into());
    }

    let mut data = Der(tbs);
    data.optional(0xA0)?; // version
    match data.next()? {
        (0xA1 | 0xA2, _, _) => {} // responderID
        _ => return Err("malformed responder id".into()),
    }
    data.expect(0x18)?; // producedAt
    let mut responses = Der(data.expect(0x30)?);
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    while !responses.is_empty() {
        let mut single = Der(responses.expect(0x30)?);
        let mut cert_id = Der(single.expect(0x30)?);
        let algorithm = Der(cert_id.expect(0x30)?).expect(0x06)?;
        let (n, k, serial) = (
            cert_id.expect(0x04)?,
            cert_id.expect(0x04)?,
            cert_id.expect(0x02)?,
        );
        let alg = match algorithm {
            OID_SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            OID_SHA256 => &digest::SHA256,
            _ => continue,
        };
        if serial != leaf.raw_serial() {
            continue;
        }
        let (name_hash, key_hash) = cert_id_hashes(leaf, issuer, alg);
        if n != name_hash.as_slice() || k != key_hash.as_slice() {
            continue;
        }
        let (status_tag, status, _) = single.next()?;
        // RFC 5019 §4: now must lie between thisUpdate and a nextUpdate
        // that is there, so an old answer cannot be replayed.
        if generalized_time(single.expect(0x18)?)? > now.saturating_add(OCSP_CLOCK_SKEW_SECS) {
            return Err("the response is not yet valid".into());
        }
        let Some(next) = single.optional(0xA0)? else {
            return Err("the response has no nextUpdate".into());
        };
        if generalized_time(Der(next).expect(0x18)?)? < now {
            return Err("the response is out of date".into());
        }
        return match status_tag {
            0x80 => Ok(Verdict::Good),
            0xA1 => {
                let mut revoked = Der(status);
                revoked.expect(0x18)?;
                let reason = match revoked.optional(0xA0)? {
                    Some(r) => Der(r).expect(0x0A)?.first().map(|c| reason_name(*c)),
                    None => None,
                };
                Ok(Verdict::Revoked(reason))
            }
            _ => Err("the responder does not know this certificate".into()),
        };
    }
    Err("the response does not name this certificate".into())
}

/// True when `cert` verifies under `issuer`'s key for `usage` (and is
/// within its dates at `now`).
fn certifies(
    cert: &CertificateDer<'_>,
    issuer: &CertificateDer<'_>,
    usage: KeyUsage,
    now: UnixTime,
) -> bool {
    let (Ok(anchor), Ok(end)) = (
        webpki::anchor_from_trusted_cert(issuer),
        EndEntityCert::try_from(cert),
    ) else {
        return false;
    };
    end.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        now,
        usage,
        None,
        None,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("testdata/revocation/", $name)).as_slice()
        };
    }

    struct Pki {
        ca: CertificateDer<'static>,
        good: CertificateDer<'static>,
        bad: CertificateDer<'static>,
    }

    fn pki() -> Pki {
        let der = |b: &[u8]| CertificateDer::from(b.to_vec());
        Pki {
            ca: der(fixture!("ca.der")),
            good: der(fixture!("good.der")),
            bad: der(fixture!("bad.der")),
        }
    }

    fn ocsp(
        response: &[u8],
        leaf: &CertificateDer<'_>,
        ca: &CertificateDer<'_>,
    ) -> Result<Verdict, String> {
        let (_, l) = X509Certificate::from_der(leaf).unwrap();
        let (_, i) = X509Certificate::from_der(ca).unwrap();
        ocsp_status(response, &l, &i, ca, UnixTime::now())
    }

    fn is_good(v: &Result<Verdict, String>) -> bool {
        matches!(v, Ok(Verdict::Good))
    }

    fn revoked_reason(v: Result<Verdict, String>) -> Option<String> {
        match v {
            Ok(Verdict::Revoked(reason)) => reason,
            other => panic!("expected revoked, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn the_leaf_names_its_responder_and_crl() {
        let p = pki();
        let (_, leaf) = X509Certificate::from_der(&p.good).unwrap();
        assert_eq!(
            pointers(&leaf),
            Pointers {
                ocsp: vec!["http://ocsp.test/".into()],
                crl: vec!["http://crl.test/ca.crl".into()],
            }
        );
    }

    #[test]
    fn an_ocsp_response_signed_by_the_issuer_or_its_responder_is_believed() {
        let p = pki();
        for good in [fixture!("good.ca.ocsp"), fixture!("good.delegated.ocsp")] {
            assert!(is_good(&ocsp(good, &p.good, &p.ca)));
        }
        for bad in [fixture!("bad.ca.ocsp"), fixture!("bad.delegated.ocsp")] {
            assert_eq!(
                revoked_reason(ocsp(bad, &p.bad, &p.ca)).as_deref(),
                Some("keyCompromise")
            );
        }
        // A response about another certificate says nothing about this one.
        assert!(ocsp(fixture!("bad.ca.ocsp"), &p.good, &p.ca).is_err());
    }

    /// Regression: the first certificate with the issuer's name was taken
    /// as the issuer, so a decoy (a rolled-over key under the same name)
    /// sent first made the leaf "not verify under the issuer sent".
    #[test]
    fn the_issuer_is_the_named_certificate_the_leaf_verifies_under() {
        let p = pki();
        let decoy = CertificateDer::from(fixture!("decoy_ca.der").to_vec());
        let sent = [decoy.clone(), p.ca.clone()];
        assert_eq!(issuer_of(&p.good, &sent), Some(&p.ca));
        assert_eq!(
            issuer_of(&p.good, std::slice::from_ref(&decoy)),
            Some(&decoy)
        );
        assert_eq!(issuer_of(&p.good, &[]), None);
    }

    /// Regression: an OCSP response with no nextUpdate, or a thisUpdate in
    /// the future, was believed whatever its age, and the staleness rule
    /// had no test.
    #[test]
    fn an_ocsp_response_must_be_current() {
        let p = pki();
        let (_, l) = X509Certificate::from_der(&p.good).unwrap();
        let (_, i) = X509Certificate::from_der(&p.ca).unwrap();
        let at = |secs| UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let good = fixture!("good.ca.ocsp");
        // Year 2300: past its nextUpdate, 100 years on.
        let stale = ocsp_status(good, &l, &i, &p.ca, at(10_413_792_000));
        assert_eq!(stale.err().as_deref(), Some("the response is out of date"));
        // Year 2000: before it was made.
        let early = ocsp_status(good, &l, &i, &p.ca, at(946_684_800));
        assert_eq!(
            early.err().as_deref(),
            Some("the response is not yet valid")
        );

        let der = |b: &[u8]| CertificateDer::from(b.to_vec());
        let (leaf, ca) = (der(fixture!("nonext.der")), der(fixture!("nonext_ca.der")));
        let no_next = ocsp(fixture!("nonext.ca.ocsp"), &leaf, &ca);
        assert_eq!(
            no_next.err().as_deref(),
            Some("the response has no nextUpdate")
        );
    }

    /// Regression: an expired leaf was said not to be signed by its issuer,
    /// which hid that it is revoked.
    #[tokio::test]
    async fn an_expired_leaf_can_still_be_a_revoked_one() {
        let der = |b: &[u8]| CertificateDer::from(b.to_vec());
        let status = check(
            &GuardedFetcher::new(),
            &der(fixture!("expired.der")),
            Some(&der(fixture!("expired_ca.der"))),
            Some(fixture!("expired.ca.ocsp")),
            Duration::from_secs(1),
        )
        .await;
        assert!(
            matches!(status, RevocationStatus::Revoked { .. }),
            "{status:?}"
        );
    }

    #[test]
    fn an_ocsp_response_from_an_uncertified_key_is_not_believed() {
        let p = pki();
        let err = ocsp(fixture!("bad.rogue.ocsp"), &p.bad, &p.ca).unwrap_err();
        assert!(err.contains("signature"), "{err}");
    }

    #[test]
    fn a_crl_verdict_needs_the_issuers_signature() {
        let p = pki();
        let now = UnixTime::now();
        let crl = fixture!("ca.crl");
        assert!(matches!(
            crl_status(crl, &p.good, &p.ca, now),
            Ok(Verdict::Good)
        ));
        match crl_status(crl, &p.bad, &p.ca, now) {
            Ok(Verdict::Revoked(reason)) => assert_eq!(reason.as_deref(), Some("keyCompromise")),
            _ => panic!("expected revoked"),
        }
        // Checked against the wrong issuer: unknown, never a verdict.
        assert!(crl_status(crl, &p.bad, &p.good, now).is_err());
        // One flipped byte in the list's signature: unknown.
        let mut tampered = crl.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(crl_status(&tampered, &p.bad, &p.ca, now).is_err());
    }

    #[tokio::test]
    async fn a_stapled_response_settles_it_without_a_fetch() {
        let p = pki();
        // The fetcher would refuse ocsp.test / crl.test anyway: no fetch is
        // needed when the staple verifies.
        let fetcher = GuardedFetcher::new();
        let status = check(
            &fetcher,
            &p.bad,
            Some(&p.ca),
            Some(fixture!("bad.ca.ocsp")),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            status,
            RevocationStatus::Revoked {
                source: RevocationSource::StapledOcsp,
                reason: Some("keyCompromise".into())
            }
        );
        let status = check(&fetcher, &p.good, None, None, Duration::from_secs(1)).await;
        assert!(matches!(status, RevocationStatus::Unknown { .. }));
    }

    /// Regression: the OCSP path trusted the issuer by name alone. A sent
    /// "issuer" that did not sign the leaf now settles nothing.
    #[tokio::test]
    async fn an_issuer_that_did_not_sign_the_leaf_settles_nothing() {
        let p = pki();
        let status = check(
            &GuardedFetcher::new(),
            &p.bad,
            Some(&p.good),
            Some(fixture!("bad.ca.ocsp")),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            status,
            RevocationStatus::Unknown {
                reason: "the certificate does not verify under the issuer sent".into()
            }
        );
    }

    #[tokio::test]
    #[ignore = "live network; run with --ignored or SEER_LIVE_TESTS=1"]
    async fn live_a_current_certificate_is_good() {
        let presented = crate::ssl::SslChecker::new()
            .presented("letsencrypt.org")
            .await
            .unwrap();
        let status =
            check_presented(&GuardedFetcher::new(), &presented, Duration::from_secs(20)).await;
        assert!(
            matches!(status, RevocationStatus::Good { .. }),
            "{status:?}"
        );
    }

    #[test]
    fn der_lengths_round_trip() {
        for len in [0usize, 5, 127, 128, 300, 70_000] {
            let content = vec![7u8; len];
            let encoded = tlv(0x04, &content);
            let mut reader = Der(&encoded);
            assert_eq!(reader.expect(0x04).unwrap(), &content[..]);
            assert!(reader.is_empty());
        }
        // Truncated and oversized input is an error, never a panic.
        assert!(Der(&[0x30, 0x05, 0x01]).next().is_err());
        assert!(Der(&[0x30, 0x85, 1, 1, 1, 1, 1]).next().is_err());
        assert!(Der(&[0x30]).next().is_err());
    }

    #[test]
    fn generalized_time_reads_utc_with_or_without_fraction() {
        assert_eq!(generalized_time(b"20260101000000Z").unwrap(), 1_767_225_600);
        assert_eq!(
            generalized_time(b"20260101000000.5Z").unwrap(),
            1_767_225_600
        );
        assert!(generalized_time(b"2026").is_err());
    }

    #[test]
    fn a_garbage_response_or_list_is_unknown_never_a_verdict() {
        use crate::tls::test_support::{CA_DER, LEAF_DER};
        let pem = |p: &str| crate::tls::test_support::cert(p);
        let (leaf, issuer) = (pem(LEAF_DER), pem(CA_DER));
        let (_, l) = X509Certificate::from_der(&leaf).unwrap();
        let (_, i) = X509Certificate::from_der(&issuer).unwrap();
        let now = UnixTime::now();
        assert!(ocsp_status(&[0x30, 0x03, 0x0A, 0x01, 0x00], &l, &i, &issuer, now).is_err());
        assert!(ocsp_status(b"garbage", &l, &i, &issuer, now).is_err());
        assert!(crl_status(b"garbage", &leaf, &issuer, now).is_err());
        // The request is one well-formed SEQUENCE.
        let request = ocsp_request(&l, &i);
        let mut reader = Der(&request);
        reader.expect(0x30).unwrap();
        assert!(reader.is_empty());
    }
}
