//! Legacy TLS version probe: does a server still accept TLS 1.0 or 1.1?
//!
//! Both versions are deprecated (RFC 8996). [`crate::tls`] cannot answer
//! this: rustls speaks only TLS 1.2 and 1.3, by design. So the probe sends
//! one hand-built ClientHello that offers an old version as its highest and
//! reads the first bytes of the reply — a ServerHello naming the version the
//! server picked, or an alert. Nothing else is sent: the connection is
//! dropped before any key exchange, so no cryptography from the old
//! protocols is needed (or linked).
//!
//! Only a fatal alert is a refusal. A warning-level alert does not end the
//! handshake — older servers send `unrecognized_name` that way for an SNI
//! name they do not serve and then carry on (RFC 6066 §3) — so the probe
//! reads past up to [`MAX_WARNING_ALERTS`] of them to the record that
//! settles the offer.
//!
//! Two offers per host, run concurrently: "up to 1.1" and "up to 1.0". The
//! hello carries no `supported_versions` extension, so a server negotiates
//! down from the offered maximum, and no `TLS_FALLBACK_SCSV`, which would
//! make a server that also speaks 1.2 refuse and so hide the answer.
//!
//! A server that closes or resets the connection has refused too — many
//! balancers answer an unsupported version that way. Only a failed connect,
//! a timeout or bytes that are not TLS leave the answer unknown, and unknown
//! is reported as such ([`LegacyTls`] fields are `None`), never as refused.
//!
//! A third offer asks a different question ([`WeakCipher`]): a TLS 1.2
//! hello listing only suites no client should use any more
//! ([`WEAK_SUITES`]: RC4, 3DES, single DES, export-grade, NULL encryption,
//! anonymous key exchange). A server that picks one accepts it; the suite it
//! names is read from the ServerHello. A server lists its suites in its own
//! order, so the one reported is its favourite among the weak, not the only
//! one it may take.
//!
//! Single attempt, like the rest of the probes; `addrs` must already be
//! SSRF-vetted, as for [`crate::tls`]'s `inspect`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::net::connect_any;

const TLS_1_0: u16 = 0x0301;
const TLS_1_1: u16 = 0x0302;
const TLS_1_2: u16 = 0x0303;

const RECORD_HANDSHAKE: u8 = 0x16;
const RECORD_ALERT: u8 = 0x15;
const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;
/// Warning alerts read past before the reply counts as unusable. One is
/// what real servers send; the bound keeps a hostile peer from feeding the
/// probe alerts until its timeout.
const MAX_WARNING_ALERTS: usize = 2;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const HANDSHAKE_SERVER_HELLO: u8 = 0x02;

/// The suites servers of the TLS 1.0/1.1 era offer, most common first. A
/// server that accepts the version but shares none of these answers with a
/// handshake-failure alert, which reads as refused: no ordinary client of
/// that era could connect either.
const CIPHER_SUITES: &[u16] = &[
    0xC013, // ECDHE-RSA-AES128-SHA
    0xC014, // ECDHE-RSA-AES256-SHA
    0xC009, // ECDHE-ECDSA-AES128-SHA
    0xC00A, // ECDHE-ECDSA-AES256-SHA
    0x002F, // RSA-AES128-SHA
    0x0035, // RSA-AES256-SHA
    0x0033, // DHE-RSA-AES128-SHA
    0x0039, // DHE-RSA-AES256-SHA
    0xC012, // ECDHE-RSA-3DES-EDE-SHA
    0x000A, // RSA-3DES-EDE-SHA
    0x0005, // RSA-RC4-128-SHA
    0x00FF, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
];

/// Cipher suites no client should negotiate, with their IANA names: the
/// only suites the weak-cipher offer lists. RC4 (RFC 7465), 3DES and DES
/// (64-bit blocks, Sweet32; RFC 8996 era), export-grade, NULL encryption
/// and anonymous key exchange (no server authentication).
const WEAK_SUITES: &[(u16, &str)] = &[
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
];

/// RSA and ECDSA with SHA-256/384/512 and SHA-1: sent with a TLS 1.2 hello,
/// where a server may refuse a client that names no signature algorithms.
const SIGNATURE_ALGORITHMS: &[u16] = &[
    0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0201, 0x0203,
];

/// x25519, secp256r1, secp384r1.
const GROUPS: &[u16] = &[0x001D, 0x0017, 0x0018];

/// Which deprecated TLS versions (RFC 8996) a server accepts. `None` means
/// the probe got no usable answer — never read it as "refused".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyTls {
    /// The server completes a hello at TLS 1.0.
    pub tls1_0: Option<bool>,
    /// The server completes a hello at TLS 1.1.
    pub tls1_1: Option<bool>,
}

impl LegacyTls {
    /// The deprecated versions the server accepts, oldest first.
    pub fn accepted(&self) -> Vec<&'static str> {
        [(self.tls1_0, "TLSv1.0"), (self.tls1_1, "TLSv1.1")]
            .into_iter()
            .filter(|(accepted, _)| *accepted == Some(true))
            .map(|(_, name)| name)
            .collect()
    }

    /// True when both versions got an answer.
    pub fn is_known(&self) -> bool {
        self.tls1_0.is_some() && self.tls1_1.is_some()
    }

    /// One phrase for a report row: the accepted versions, `not accepted`
    /// once both are known to be refused, `None` while that is not known.
    pub fn summary(&self) -> Option<String> {
        let accepted = self.accepted();
        if !accepted.is_empty() {
            Some(format!("accepts {} (deprecated)", accepted.join(", ")))
        } else if self.is_known() {
            Some("not accepted".to_string())
        } else {
            None
        }
    }
}

/// Whether a server negotiates a cipher suite that is broken or obsolete
/// (RC4, 3DES, DES, export-grade, NULL, anonymous) when offered nothing
/// else. `accepted` is `None` when the probe got no usable answer — never
/// read it as "refused".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeakCipher {
    /// The server picked a weak suite.
    pub accepted: Option<bool>,
    /// The suite it picked (IANA name): the one it prefers among the weak.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
}

impl WeakCipher {
    /// One phrase for a report row, `None` while the answer is not known.
    pub fn summary(&self) -> Option<String> {
        match (self.accepted?, &self.suite) {
            (true, Some(suite)) => Some(format!("accepts {suite}")),
            (true, None) => Some("accepted".to_string()),
            (false, _) => Some("not accepted".to_string()),
        }
    }

    /// Reads the weak-cipher offer's outcome.
    fn from_offer(offer: Offer, suite: Option<u16>) -> Self {
        let named = suite.and_then(|picked| {
            WEAK_SUITES
                .iter()
                .find(|(id, _)| *id == picked)
                .map(|(_, name)| (*name).to_string())
        });
        match (offer, named) {
            (Offer::Selected(_), Some(name)) => Self {
                accepted: Some(true),
                suite: Some(name),
            },
            (Offer::Refused, _) => Self {
                accepted: Some(false),
                suite: None,
            },
            // No answer, or a hello naming a suite that was never offered.
            (Offer::Selected(_) | Offer::Unknown, _) => Self::default(),
        }
    }
}

/// What a server did with one offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offer {
    /// A ServerHello naming this version.
    Selected(u16),
    /// A fatal alert, or the connection closed or reset.
    Refused,
    /// No connection, no reply in time, or a reply that is not TLS.
    Unknown,
}

/// Probes `host` (the SNI name) at `addrs` for TLS 1.0 and 1.1. The connect
/// and the exchange of each offer are each bounded by `timeout`. Never
/// fails: what could not be learned is `None`.
pub(crate) async fn probe(host: &str, addrs: &[SocketAddr], timeout: Duration) -> LegacyTls {
    let (up_to_1_1, up_to_1_0) = tokio::join!(
        offer(host, addrs, TLS_1_1, CIPHER_SUITES, timeout),
        offer(host, addrs, TLS_1_0, CIPHER_SUITES, timeout),
    );
    combine(up_to_1_1.0, up_to_1_0.0)
}

/// Offers `host` at `addrs` only [`WEAK_SUITES`], at TLS 1.2 and below, and
/// reports whether it picked one. Bounded like [`probe`]; never fails.
pub(crate) async fn probe_weak_cipher(
    host: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> WeakCipher {
    let suites: Vec<u16> = WEAK_SUITES.iter().map(|(id, _)| *id).collect();
    let (offer, suite) = offer(host, addrs, TLS_1_2, &suites, timeout).await;
    WeakCipher::from_offer(offer, suite)
}

/// Reads the two offers together: a server offered "up to 1.1" that picks
/// 1.0 has answered for both versions.
fn combine(up_to_1_1: Offer, up_to_1_0: Offer) -> LegacyTls {
    let tls1_1 = match up_to_1_1 {
        Offer::Selected(TLS_1_1) => Some(true),
        Offer::Selected(_) | Offer::Refused => Some(false),
        Offer::Unknown => None,
    };
    let tls1_0 = match (up_to_1_0, up_to_1_1) {
        (Offer::Selected(TLS_1_0), _) | (_, Offer::Selected(TLS_1_0)) => Some(true),
        (Offer::Selected(_) | Offer::Refused, _) => Some(false),
        (Offer::Unknown, _) => None,
    };
    LegacyTls { tls1_0, tls1_1 }
}

/// Sends one ClientHello whose highest version is `max_version`, listing
/// `suites`, and reads the server's first reply: what it did with the
/// offer and, when the ServerHello is complete enough to say, the cipher
/// suite it picked.
async fn offer(
    host: &str,
    addrs: &[SocketAddr],
    max_version: u16,
    suites: &[u16],
    timeout: Duration,
) -> (Offer, Option<u16>) {
    let Ok(mut stream) = connect_any(addrs, timeout, TcpStream::connect).await else {
        return (Offer::Unknown, None);
    };
    let hello = client_hello(host, max_version, suites, rand::random());
    let exchange = async {
        stream.write_all(&hello).await?;
        let offer = read_reply(&mut stream).await?;
        let suite = match offer {
            Offer::Selected(_) => read_selected_suite(&mut stream).await.ok(),
            _ => None,
        };
        Ok::<_, std::io::Error>((offer, suite))
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) if is_hang_up(&e) => (Offer::Refused, None),
        Ok(Err(_)) | Err(_) => (Offer::Unknown, None),
    }
}

/// Reads on from the ServerHello's version field to the suite it picked:
/// random (32), session id (1 + up to 32), cipher suite (2).
async fn read_selected_suite(stream: &mut TcpStream) -> std::io::Result<u16> {
    let mut random_and_len = [0u8; 33];
    stream.read_exact(&mut random_and_len).await?;
    let session_id_len = usize::from(random_and_len[32]);
    if session_id_len > 32 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut rest = [0u8; 34];
    let rest = &mut rest[..session_id_len + 2];
    stream.read_exact(rest).await?;
    Ok(u16::from_be_bytes([
        rest[session_id_len],
        rest[session_id_len + 1],
    ]))
}

/// The peer ended the connection instead of answering.
fn is_hang_up(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    matches!(
        e.kind(),
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe
    )
}

/// Reads the reply up to the record that settles the offer: a handshake
/// record (its first six bytes carry the message type and the version the
/// server picked) or a fatal alert. Warning alerts are read past, at most
/// [`MAX_WARNING_ALERTS`] of them; every read is a fixed-size one.
async fn read_reply(stream: &mut TcpStream) -> std::io::Result<Offer> {
    for _ in 0..=MAX_WARNING_ALERTS {
        let mut record = [0u8; 5];
        stream.read_exact(&mut record).await?;
        match record[0] {
            RECORD_ALERT => {
                // A cleartext alert is exactly level (1) + description (1).
                if u16::from_be_bytes([record[3], record[4]]) != 2 {
                    return Ok(Offer::Unknown);
                }
                let mut alert = [0u8; 2];
                stream.read_exact(&mut alert).await?;
                match alert[0] {
                    ALERT_LEVEL_FATAL => return Ok(Offer::Refused),
                    // The handshake goes on: the next record decides.
                    ALERT_LEVEL_WARNING => {}
                    _ => return Ok(Offer::Unknown),
                }
            }
            RECORD_HANDSHAKE => {
                // type (1), length (3), server_version (2).
                let mut head = [0u8; 6];
                stream.read_exact(&mut head).await?;
                return Ok(if head[0] == HANDSHAKE_SERVER_HELLO {
                    Offer::Selected(u16::from_be_bytes([head[4], head[5]]))
                } else {
                    Offer::Unknown
                });
            }
            _ => return Ok(Offer::Unknown),
        }
    }
    // Nothing but warnings: not an answer either way.
    Ok(Offer::Unknown)
}

/// Appends `body` behind a big-endian length prefix of `width` bytes. Every
/// body here is far below the prefix's range (the longest is the hello
/// itself: a host name of at most 253 bytes plus fixed fields).
fn length_prefixed(out: &mut Vec<u8>, width: usize, body: &[u8]) {
    let len = (body.len() as u64).to_be_bytes();
    out.extend_from_slice(&len[len.len() - width..]);
    out.extend_from_slice(body);
}

fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    length_prefixed(out, 2, body);
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// A ClientHello record offering `max_version` as its highest version and
/// `suites` (RFC 4346 §7.4.1.2), with SNI unless `host` is an IP literal,
/// and `signature_algorithms` from TLS 1.2 up.
fn client_hello(host: &str, max_version: u16, suites: &[u16], random: [u8; 32]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        // server_name: a list of one host_name (type 0) entry.
        let mut entry = vec![0u8];
        length_prefixed(&mut entry, 2, host.as_bytes());
        let mut list = Vec::new();
        length_prefixed(&mut list, 2, &entry);
        extension(&mut extensions, 0x0000, &list);
    }
    let mut groups = Vec::new();
    length_prefixed(&mut groups, 2, &u16_list(GROUPS));
    extension(&mut extensions, 0x000A, &groups);
    // ec_point_formats: uncompressed only.
    extension(&mut extensions, 0x000B, &[1, 0]);
    if max_version >= TLS_1_2 {
        let mut algorithms = Vec::new();
        length_prefixed(&mut algorithms, 2, &u16_list(SIGNATURE_ALGORITHMS));
        extension(&mut extensions, 0x000D, &algorithms);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&max_version.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0); // no session id
    length_prefixed(&mut body, 2, &u16_list(suites));
    body.extend_from_slice(&[1, 0]); // one compression method: null
    length_prefixed(&mut body, 2, &extensions);

    let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
    length_prefixed(&mut handshake, 3, &body);

    // The record layer names TLS 1.0 whatever the hello offers, as clients
    // of every version do for a first flight.
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend_from_slice(&TLS_1_0.to_be_bytes());
    length_prefixed(&mut record, 2, &handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const TIMEOUT: Duration = Duration::from_secs(2);

    /// What the fake server does with a hello offering `max_version`.
    #[derive(Clone, Copy)]
    enum Reply {
        /// A ServerHello picking the lower of the offer and this version.
        UpTo(u16),
        Alert,
        /// This many warning-level `unrecognized_name` alerts, then the
        /// ServerHello of `UpTo`.
        WarningsThen(usize, u16),
        /// A warning alert, then a fatal one.
        WarningThenFatal,
        /// A warning alert, then the connection closes.
        WarningThenClose,
        /// An alert record whose length is not the two bytes of an alert.
        OddAlert,
        Close,
        /// A full ServerHello at the offered version picking this suite,
        /// behind a session id of this many bytes.
        Picks(u16, u8),
        /// Accept, read, and never answer.
        Silent,
        NotTls,
    }

    /// A loopback server that answers every connection per `reply`, after
    /// checking the hello is well formed.
    async fn serve(reply: Reply) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut record = [0u8; 5];
                    stream.read_exact(&mut record).await.unwrap();
                    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
                    let mut hello = vec![0u8; len];
                    stream.read_exact(&mut hello).await.unwrap();
                    assert_eq!(hello[0], HANDSHAKE_CLIENT_HELLO);
                    let offered = u16::from_be_bytes([hello[4], hello[5]]);
                    // Warning-level unrecognized_name (112).
                    const WARNING: [u8; 7] = [RECORD_ALERT, 3, 1, 0, 2, 1, 112];
                    const FATAL: [u8; 7] = [RECORD_ALERT, 3, 1, 0, 2, 2, 70];
                    let server_hello = |max: u16| {
                        let picked = offered.min(max).to_be_bytes();
                        [
                            RECORD_HANDSHAKE,
                            3,
                            1,
                            0,
                            6,
                            HANDSHAKE_SERVER_HELLO,
                            0,
                            0,
                            2,
                            picked[0],
                            picked[1],
                        ]
                    };
                    match reply {
                        Reply::UpTo(max) => stream.write_all(&server_hello(max)).await.unwrap(),
                        Reply::WarningsThen(warnings, max) => {
                            let mut bytes = WARNING.repeat(warnings);
                            bytes.extend_from_slice(&server_hello(max));
                            stream.write_all(&bytes).await.unwrap();
                        }
                        Reply::WarningThenFatal => {
                            stream.write_all(&[WARNING, FATAL].concat()).await.unwrap();
                        }
                        Reply::WarningThenClose => stream.write_all(&WARNING).await.unwrap(),
                        Reply::OddAlert => stream
                            .write_all(&[RECORD_ALERT, 3, 1, 0, 3, 1, 112, 0])
                            .await
                            .unwrap(),
                        // Fatal protocol_version alert.
                        Reply::Alert => stream.write_all(&FATAL).await.unwrap(),
                        Reply::Close => {}
                        Reply::Picks(suite, session_id_len) => {
                            let mut body = offered.to_be_bytes().to_vec();
                            body.extend_from_slice(&[9; 32]);
                            body.push(session_id_len);
                            body.extend(std::iter::repeat_n(1, usize::from(session_id_len)));
                            body.extend_from_slice(&suite.to_be_bytes());
                            body.push(0);
                            let mut handshake = vec![HANDSHAKE_SERVER_HELLO];
                            length_prefixed(&mut handshake, 3, &body);
                            let mut record = vec![RECORD_HANDSHAKE, 3, 3];
                            length_prefixed(&mut record, 2, &handshake);
                            stream.write_all(&record).await.unwrap();
                        }
                        Reply::Silent => std::future::pending().await,
                        Reply::NotTls => stream.write_all(b"HTTP/1.1 400 Bad\r\n").await.unwrap(),
                    }
                });
            }
        });
        addr
    }

    async fn probed(reply: Reply) -> LegacyTls {
        probe("legacy.test", &[serve(reply).await], TIMEOUT).await
    }

    fn known(tls1_0: bool, tls1_1: bool) -> LegacyTls {
        LegacyTls {
            tls1_0: Some(tls1_0),
            tls1_1: Some(tls1_1),
        }
    }

    #[tokio::test]
    async fn each_version_is_reported_on_its_own() {
        assert_eq!(probed(Reply::UpTo(TLS_1_2)).await, known(true, true));
        assert_eq!(probed(Reply::UpTo(TLS_1_1)).await, known(true, true));
        // A 1.0-only server answers the "up to 1.1" offer with 1.0.
        assert_eq!(probed(Reply::UpTo(TLS_1_0)).await, known(true, false));
        assert_eq!(
            known(true, false).accepted(),
            vec!["TLSv1.0"],
            "oldest first, accepted only"
        );
    }

    #[tokio::test]
    async fn an_alert_or_a_hang_up_is_a_refusal() {
        assert_eq!(probed(Reply::Alert).await, known(false, false));
        assert_eq!(probed(Reply::Close).await, known(false, false));
        assert!(known(false, false).accepted().is_empty());
    }

    /// A warning-level alert does not end the handshake (RFC 6066 §3 lets a
    /// server warn `unrecognized_name` and go on): the ServerHello behind
    /// it is the answer. Reading every alert as a refusal reported a server
    /// that completes TLS 1.0 hellos as not accepting it.
    #[tokio::test]
    async fn a_warning_alert_before_the_server_hello_is_not_a_refusal() {
        assert_eq!(
            probed(Reply::WarningsThen(1, TLS_1_0)).await,
            known(true, false)
        );
        assert_eq!(
            probed(Reply::WarningsThen(MAX_WARNING_ALERTS, TLS_1_2)).await,
            known(true, true)
        );
        // What follows the warning still decides: fatal or a hang-up refuses.
        assert_eq!(probed(Reply::WarningThenFatal).await, known(false, false));
        assert_eq!(probed(Reply::WarningThenClose).await, known(false, false));
    }

    /// The read past warnings is bounded, and an alert record that is not
    /// two bytes long is not read as an alert at all.
    #[tokio::test]
    async fn endless_warnings_and_malformed_alerts_are_unknown() {
        assert_eq!(
            probed(Reply::WarningsThen(MAX_WARNING_ALERTS + 1, TLS_1_0)).await,
            LegacyTls::default()
        );
        assert_eq!(probed(Reply::OddAlert).await, LegacyTls::default());
    }

    /// Unknown is never "refused": a silent server, bytes that are not TLS
    /// and a port nothing listens on all leave both answers open.
    #[tokio::test]
    async fn no_usable_answer_is_unknown() {
        let silent = serve(Reply::Silent).await;
        let short = Duration::from_millis(150);
        assert_eq!(
            probe("legacy.test", &[silent], short).await,
            LegacyTls::default()
        );
        assert_eq!(probed(Reply::NotTls).await, LegacyTls::default());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let unreachable = probe("legacy.test", &[closed], TIMEOUT).await;
        assert_eq!(unreachable, LegacyTls::default());
        assert!(!unreachable.is_known());
    }

    async fn weak(reply: Reply) -> WeakCipher {
        probe_weak_cipher("legacy.test", &[serve(reply).await], TIMEOUT).await
    }

    /// The suite a server picks from a weak-only offer is named; a refusal
    /// is "not accepted"; anything else is unknown.
    #[tokio::test]
    async fn a_weak_cipher_pick_is_named() {
        let picked = weak(Reply::Picks(0x000A, 32)).await;
        assert_eq!(picked.accepted, Some(true));
        assert_eq!(
            picked.suite.as_deref(),
            Some("TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        );
        assert_eq!(
            picked.summary().as_deref(),
            Some("accepts TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        );
        assert_eq!(
            weak(Reply::Picks(0x0005, 0)).await.suite.as_deref(),
            Some("TLS_RSA_WITH_RC4_128_SHA")
        );

        for refusal in [Reply::Alert, Reply::Close] {
            let refused = weak(refusal).await;
            assert_eq!(refused.accepted, Some(false));
            assert_eq!(refused.summary().as_deref(), Some("not accepted"));
        }

        // A suite that was never offered, a hello cut off before the suite,
        // and bytes that are not TLS: no claim either way.
        for unusable in [Reply::Picks(0xC02F, 0), Reply::UpTo(TLS_1_2), Reply::NotTls] {
            let unknown = weak(unusable).await;
            assert_eq!(unknown, WeakCipher::default());
            assert_eq!(unknown.summary(), None);
        }
    }

    /// The weak offer lists only weak suites, and names its signature
    /// algorithms as a TLS 1.2 client must.
    #[test]
    fn the_weak_offer_lists_no_sound_suite() {
        let ids: Vec<u16> = WEAK_SUITES.iter().map(|(id, _)| *id).collect();
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ids.len(), "duplicate suite id");
        for (_, name) in WEAK_SUITES {
            assert!(
                ["RC4", "3DES", "_DES", "NULL", "anon", "EXPORT"]
                    .iter()
                    .any(|weak| name.contains(weak)),
                "{name} is not a weak suite"
            );
        }
        let hello = client_hello("example.com", TLS_1_2, &ids, [0; 32]);
        assert_eq!(&hello[9..11], &TLS_1_2.to_be_bytes());
        assert!(hello.windows(4).any(|w| w == [0x00, 0x0D, 0x00, 0x12]));
        // The legacy hellos stay as they were: no such extension.
        let legacy = client_hello("example.com", TLS_1_1, CIPHER_SUITES, [0; 32]);
        assert!(!legacy.windows(4).any(|w| w == [0x00, 0x0D, 0x00, 0x12]));
    }

    #[test]
    fn offers_combine_per_version() {
        use Offer::*;
        assert_eq!(
            combine(Selected(TLS_1_1), Selected(TLS_1_0)),
            known(true, true)
        );
        assert_eq!(combine(Refused, Refused), known(false, false));
        // 1.1 only: the "up to 1.0" offer is refused.
        assert_eq!(combine(Selected(TLS_1_1), Refused), known(false, true));
        // SSL 3.0 picked: neither TLS version.
        assert_eq!(
            combine(Selected(0x0300), Selected(0x0300)),
            known(false, false)
        );
        // One offer lost: the other still answers what it can.
        assert_eq!(
            combine(Unknown, Selected(TLS_1_0)),
            LegacyTls {
                tls1_0: Some(true),
                tls1_1: None
            }
        );
        assert_eq!(
            combine(Selected(TLS_1_0), Unknown),
            known(true, false),
            "an 'up to 1.1' offer answered with 1.0 settles both"
        );
        assert_eq!(
            combine(Refused, Unknown),
            LegacyTls {
                tls1_0: None,
                tls1_1: Some(false)
            }
        );
    }

    /// Every length prefix in the hello matches what follows it, and the
    /// fields sit where RFC 4346 §7.4.1.2 puts them.
    #[test]
    fn client_hello_is_well_formed() {
        let hello = client_hello("example.com", TLS_1_1, CIPHER_SUITES, [7; 32]);
        assert_eq!(&hello[..3], &[RECORD_HANDSHAKE, 3, 1]);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len, hello.len() - 5);
        let handshake = &hello[5..];
        assert_eq!(handshake[0], HANDSHAKE_CLIENT_HELLO);
        let body_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        assert_eq!(body_len, handshake.len() - 4);
        let body = &handshake[4..];
        assert_eq!(&body[..2], &TLS_1_1.to_be_bytes());
        assert_eq!(&body[2..34], &[7; 32]);
        assert_eq!(body[34], 0, "no session id");
        let suites_len = usize::from(u16::from_be_bytes([body[35], body[36]]));
        assert_eq!(suites_len, CIPHER_SUITES.len() * 2);
        let suites = &body[37..37 + suites_len];
        assert!(
            !suites.chunks(2).any(|s| s == [0x56, 0x00]),
            "TLS_FALLBACK_SCSV would make a 1.2 server refuse"
        );
        let rest = &body[37 + suites_len..];
        assert_eq!(&rest[..2], &[1, 0], "null compression only");
        let ext_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        assert_eq!(ext_len, rest.len() - 4);
        // First extension: server_name, carrying the host.
        assert_eq!(&rest[4..6], &[0, 0]);
        assert!(hello
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"));

        // An IP literal carries no SNI (RFC 6066 §3).
        let ip = client_hello("192.0.2.1", TLS_1_0, CIPHER_SUITES, [0; 32]);
        assert!(!ip.windows(9).any(|w| w == b"192.0.2.1"));
        assert_eq!(&ip[9..11], &TLS_1_0.to_be_bytes());
    }

    /// Live check of the hand-built hello against servers known to speak
    /// each version (badssl.com's dedicated ports).
    #[tokio::test]
    #[ignore = "live network"]
    async fn live_badssl_legacy_ports() {
        async fn at(host: &str, port: u16) -> LegacyTls {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
                .await
                .unwrap()
                .collect();
            probe(host, &addrs, Duration::from_secs(10)).await
        }
        assert_eq!(at("tls-v1-0.badssl.com", 1010).await.tls1_0, Some(true));
        assert_eq!(at("tls-v1-1.badssl.com", 1011).await.tls1_1, Some(true));
        assert_eq!(at("tls-v1-2.badssl.com", 1012).await, known(false, false));
    }
}
