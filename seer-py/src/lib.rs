//! PyO3 bindings: the Python package `seer` (distribution `domain-seer`).
//!
//! Every call runs on one process-wide Tokio runtime (`OnceLock`) against
//! clients held in `LazyLock` statics, so nothing is built per call. The
//! `call_fn!` and `bulk_fn!` macros generate the one-core-call and bulk
//! bindings; results return as Python dicts and lists. Errors become
//! `ValueError`, `TimeoutError`, `ConnectionError` or a `seer.SeerError`
//! subclass picked by `SeerError::category()` through `category_exceptions!`.
//! A new binding also goes in the `#[pymodule_export]` list and in
//! `python/seer/__init__.py` with its `__all__` entry.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{LazyLock, Mutex, MutexGuard, OnceLock};

use pyo3::exceptions::{PyConnectionError, PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyType};
use pyo3::Py;
use seer_core::{
    bulk::{BulkExecutor, BulkOperation},
    dns::{
        DelegationChecker, DnsComparator, DnsFollower, DnsResolver, DnsTracer, DnssecChecker,
        FollowConfig, NameserverSpec, PropagationChecker, RecordType,
    },
    lookup::SmartLookup,
    rdap::RdapClient,
    status::StatusClient,
    whois::WhoisClient,
    Auditor, AvailabilityChecker, DomainDiffer, ErrorCategory, SeerError, SslChecker,
    SubdomainEnumerator,
};
use tokio::sync::watch;

/// Global cancellation sender for the currently-active `dns_follow` call.
///
/// The sender is replaced at the start of each `dns_follow` invocation so that
/// calls do not see cancellations from previous calls. `cancel_follow()`
/// signals whatever call is currently active.
fn follow_cancel_sender() -> &'static Mutex<watch::Sender<bool>> {
    static INSTANCE: OnceLock<Mutex<watch::Sender<bool>>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let (tx, _rx) = watch::channel(false);
        Mutex::new(tx)
    })
}

/// Poison-tolerant lock helper for the follow cancel sender.
///
/// If a prior `dns_follow` panicked while holding this lock, the mutex is
/// poisoned. We recover the inner value rather than propagating the panic —
/// the channel's state is effectively "fresh" since the worst case is that a
/// stale cancel signal is in the watch, and each `dns_follow` installs a new
/// channel anyway.
fn lock_follow() -> MutexGuard<'static, watch::Sender<bool>> {
    follow_cancel_sender()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Guard enforcing that only a single `dns_follow` call is active at a time.
///
/// `dns_follow` installs a shared `watch::Sender<bool>` into a global slot so
/// that `cancel_follow()` can signal the running task. Without a guard, a
/// concurrent call would silently overwrite the sender, leaking the ability to
/// cancel the earlier call. We fail loudly instead.
static FOLLOW_ACTIVE: AtomicBool = AtomicBool::new(false);

struct FollowActiveGuard;

impl FollowActiveGuard {
    fn acquire() -> PyResult<Self> {
        if FOLLOW_ACTIVE
            .compare_exchange(false, true, SeqCst, SeqCst)
            .is_err()
        {
            return Err(PyRuntimeError::new_err(
                "dns_follow is already running; cancel it or wait",
            ));
        }
        Ok(Self)
    }
}

impl Drop for FollowActiveGuard {
    fn drop(&mut self) {
        FOLLOW_ACTIVE.store(false, SeqCst);
    }
}

fn get_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime")
    })
}

/// Typed Python exceptions for the `SeerError` categories that have no
/// builtin equivalent. All derive from `seer.SeerError`, itself a
/// `RuntimeError` subclass, so `except RuntimeError` keeps catching them.
/// Callers (seer-api's REST status mapping and MCP retry advice) branch on
/// the class, never on the message text.
mod exceptions {
    use pyo3::create_exception;
    use pyo3::exceptions::PyRuntimeError;

    create_exception!(
        seer,
        SeerError,
        PyRuntimeError,
        "Base class of seer's typed errors (a RuntimeError subclass)."
    );
    create_exception!(
        seer,
        RateLimitedError,
        SeerError,
        "An upstream registry or service rate-limited the request; retry after a backoff."
    );
    create_exception!(
        seer,
        WhoisServerNotFoundError,
        SeerError,
        "No WHOIS server is known for the domain's TLD; retrying will not help."
    );
    create_exception!(seer, DnsError, SeerError, "DNS resolution failed.");
    create_exception!(
        seer,
        UpstreamError,
        SeerError,
        "A WHOIS, RDAP or HTTP upstream failed; may be transient."
    );
    create_exception!(
        seer,
        LookupFailedError,
        SeerError,
        "Every lookup source failed for the domain; retrying will not help."
    );
    create_exception!(
        seer,
        ParseError,
        SeerError,
        "An upstream response could not be parsed."
    );
    create_exception!(
        seer,
        TlsError,
        SeerError,
        "Certificate or TLS inspection failed."
    );
    create_exception!(seer, ConfigError, SeerError, "Invalid seer configuration.");
}

/// The one table of which Python exception each `ErrorCategory` raises.
/// Generates both directions from it:
///
/// - `seer_err_to_py`: a `SeerError` as a Python exception. The class comes
///   from the error's category and the text from the root cause's
///   `sanitized_message()`, so internal URLs, hostnames and raw system
///   errors never reach Python, and a retried timeout still surfaces as
///   `TimeoutError`.
/// - `exception_type`: the class object for a category, which
///   `error_status_table` hands to seer-api.
///
/// Callers branch on the class, never on the message text.
macro_rules! category_exceptions {
    ($($category:ident => $exception:ty,)*) => {
        fn seer_err_to_py(e: &SeerError) -> PyErr {
            let msg = e.root_cause().sanitized_message();
            match e.category() {
                $(ErrorCategory::$category => <$exception>::new_err(msg),)*
                // ErrorCategory is non_exhaustive: a category added in core
                // raises the base class until it gets a row here.
                _ => exceptions::SeerError::new_err(msg),
            }
        }

        fn exception_type(py: Python<'_>, category: ErrorCategory) -> Bound<'_, PyType> {
            match category {
                $(ErrorCategory::$category => py.get_type::<$exception>(),)*
                _ => py.get_type::<exceptions::SeerError>(),
            }
        }
    };
}

category_exceptions! {
    InvalidInput => PyValueError,
    Timeout => PyTimeoutError,
    Connection => PyConnectionError,
    RateLimited => exceptions::RateLimitedError,
    WhoisServerNotFound => exceptions::WhoisServerNotFoundError,
    Dns => exceptions::DnsError,
    Upstream => exceptions::UpstreamError,
    LookupFailed => exceptions::LookupFailedError,
    Parse => exceptions::ParseError,
    Tls => exceptions::TlsError,
    Config => exceptions::ConfigError,
    Other => exceptions::SeerError,
}

/// Run an async `SeerError`-returning future on the shared Tokio runtime and
/// marshal the outcome into a `PyResult`.
///
/// Errors are routed through `seer_err_to_py` so that sanitized, typed
/// messages reach the caller. Panic safety comes from
/// [`run_async_infallible`].
fn run_async<F, T>(py: Python<'_>, fut: F) -> PyResult<T>
where
    F: Future<Output = seer_core::Result<T>> + Send,
    T: Send,
{
    run_async_infallible(py, fut)?.map_err(|e| seer_err_to_py(&e))
}

/// Serialize a Rust response to `serde_json::Value`, mapping any error to a
/// generic `PyRuntimeError`. `serde_json::to_value` on our own domain types
/// should never fail; if it does, that's an internal bug — do not leak the
/// underlying error text (which could include type/field names) to callers.
fn serialize_response<T: serde::Serialize>(value: &T) -> PyResult<serde_json::Value> {
    serde_json::to_value(value)
        .map_err(|_| PyRuntimeError::new_err("internal error: failed to serialize response"))
}

/// Serialize a core response and convert it into a Python object.
fn to_py<'py, T: serde::Serialize>(py: Python<'py>, value: &T) -> PyResult<Bound<'py, PyAny>> {
    json_to_python(py, &serialize_response(value)?)
}

/// Parse a DNS record-type name; an unknown one raises `ValueError`.
fn parse_record_type(record_type: &str) -> PyResult<RecordType> {
    record_type
        .parse()
        .map_err(|e: SeerError| seer_err_to_py(&e))
}

/// Run a future on the shared Tokio runtime with the GIL released. Used
/// directly for futures that do not return a `SeerError` (e.g.
/// `BulkExecutor::execute`, which reports per-item failures in the returned
/// `Vec<BulkResult>`).
///
/// Wraps the `block_on` in `std::panic::catch_unwind`: a panic that unwinds
/// through the FFI boundary is UB and would abort the Python process. Common
/// causes include calling a blocking runtime from inside another async runtime
/// (e.g. from `asyncio`) which tokio explicitly panics on. We surface that as
/// a `RuntimeError` instead.
fn run_async_infallible<F, T>(py: Python<'_>, fut: F) -> PyResult<T>
where
    F: Future<Output = T> + Send,
    T: Send,
{
    py.detach(
        || match catch_unwind(AssertUnwindSafe(|| get_runtime().block_on(fut))) {
            Ok(v) => Ok(v),
            Err(_) => Err(PyRuntimeError::new_err(
                "panic in seer runtime (likely nested async context or internal bug)",
            )),
        },
    )
}

/// How often [`run_interruptible`] wakes to let Python handle pending signals.
const SIGNAL_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// [`run_async`] for long-running calls that must stay interruptible.
///
/// `block_on` with the GIL released never returns to the interpreter, so a
/// Ctrl-C raised during it is only seen once the whole call is over — up to
/// an hour for `dns_follow`. Instead the future runs as a task on the shared
/// runtime, and every [`SIGNAL_POLL`] the GIL is reattached to run
/// `check_signals`; when a handler raises (`KeyboardInterrupt`), the task is
/// aborted and that exception propagates.
fn run_interruptible<F, T>(py: Python<'_>, fut: F) -> PyResult<T>
where
    F: Future<Output = seer_core::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let mut task = get_runtime().spawn(fut);
    loop {
        let step = py.detach(|| {
            catch_unwind(AssertUnwindSafe(|| {
                // The timer is built inside the runtime: `timeout()` needs
                // its time driver in context.
                get_runtime().block_on(async { tokio::time::timeout(SIGNAL_POLL, &mut task).await })
            }))
        });
        match step {
            Ok(Ok(Ok(result))) => return result.map_err(|e| seer_err_to_py(&e)),
            // The task panicked (or was aborted elsewhere).
            Ok(Ok(Err(_join))) => {
                return Err(PyRuntimeError::new_err("panic in seer runtime task"))
            }
            Ok(Err(_elapsed)) => {
                if let Err(interrupt) = py.check_signals() {
                    task.abort();
                    return Err(interrupt);
                }
            }
            Err(_) => {
                task.abort();
                return Err(PyRuntimeError::new_err(
                    "panic in seer runtime (likely nested async context or internal bug)",
                ));
            }
        }
    }
}

// Process-wide core clients, each built on first use and shared by every call.
static SMART_LOOKUP: LazyLock<SmartLookup> = LazyLock::new(SmartLookup::new);
static WHOIS_CLIENT: LazyLock<WhoisClient> = LazyLock::new(WhoisClient::new);
static RDAP_CLIENT: LazyLock<RdapClient> = LazyLock::new(RdapClient::new);
static DNS_RESOLVER: LazyLock<DnsResolver> = LazyLock::new(DnsResolver::new);
static DNS_TRACER: LazyLock<DnsTracer> = LazyLock::new(DnsTracer::new);
static PROPAGATION_CHECKER: LazyLock<PropagationChecker> = LazyLock::new(PropagationChecker::new);
static STATUS_CLIENT: LazyLock<StatusClient> = LazyLock::new(StatusClient::new);
static AVAILABILITY_CHECKER: LazyLock<AvailabilityChecker> =
    LazyLock::new(AvailabilityChecker::new);
static SUBDOMAIN_ENUMERATOR: LazyLock<SubdomainEnumerator> =
    LazyLock::new(SubdomainEnumerator::new);
static SSL_CHECKER: LazyLock<SslChecker> = LazyLock::new(SslChecker::new);
static DNSSEC_CHECKER: LazyLock<DnssecChecker> = LazyLock::new(DnssecChecker::new);
static DELEGATION_CHECKER: LazyLock<DelegationChecker> = LazyLock::new(DelegationChecker::new);
static DNS_COMPARATOR: LazyLock<DnsComparator> = LazyLock::new(DnsComparator::new);
static DNS_FOLLOWER: LazyLock<DnsFollower> = LazyLock::new(DnsFollower::new);
static DOMAIN_DIFFER: LazyLock<DomainDiffer> = LazyLock::new(DomainDiffer::new);
static AUDITOR: LazyLock<Auditor> = LazyLock::new(Auditor::new);
static ROUTING_CHECKER: LazyLock<seer_core::RoutingChecker> =
    LazyLock::new(seer_core::RoutingChecker::new);
static ABUSE_LOOKUP: LazyLock<seer_core::AbuseLookup> = LazyLock::new(seer_core::AbuseLookup::new);
static PARKING_CHECKER: LazyLock<seer_core::ParkingChecker> =
    LazyLock::new(seer_core::ParkingChecker::new);
static STACK_CHECKER: LazyLock<seer_core::StackChecker> =
    LazyLock::new(seer_core::StackChecker::new);
static SERVICE_CHECKER: LazyLock<seer_core::ServiceChecker> =
    LazyLock::new(seer_core::ServiceChecker::new);

/// Validate that a host is safe to connect to (not a reserved/loopback/private IP).
///
/// Wraps `seer_core::net::validate_public_host`. Raises `ValueError` if the host
/// is an IP literal in a reserved range, or if it resolves to such an address.
/// Used by `seer-api` to block SSRF before dispatching outbound calls.
#[pyfunction]
fn validate_public_host(py: Python<'_>, host: String, port: u16) -> PyResult<()> {
    run_async(py, async move {
        seer_core::net::validate_public_host(&host, port).await
    })
}

/// The `(host, port)` a nameserver spec (`8.8.8.8`, `9.9.9.9:5353`,
/// `tls://host[:port]`, `https://host[:port][/path]`) makes the resolver
/// contact, or `None` for a spec seer-core rejects. Lets `seer-api` SSRF-check
/// the address actually connected to with the core's own parser rather than
/// a hand-synced copy. Pure parsing; no network I/O.
#[pyfunction]
fn nameserver_target(spec: &str) -> Option<(String, u16)> {
    NameserverSpec::parse(spec).ok().map(|s| (s.host, s.port))
}

/// `host` as seer-core normalizes a probe target (`normalize_host`: scheme,
/// path, userinfo, port and trailing dot dropped, lowercased, IDN to
/// punycode), or `None` for input it rejects. Lets `seer-api` recognize an IP
/// literal in whatever spelling core would reduce to one (`127.0.0.1.`,
/// `127.0.0.1:443`, `https://127.0.0.1/`) with core's own normalization
/// rather than a hand-synced copy. Pure; no network I/O.
#[pyfunction]
fn normalize_host(host: &str) -> Option<String> {
    seer_core::validation::normalize_host(host).ok()
}

/// Every error category's Python exception class with the HTTP status
/// seer-core assigns it, as `(class, status)` pairs. The base
/// `seer.SeerError` row is last, so a first-match `isinstance` walk reaches
/// each subclass first. Lets `seer-api` map exceptions to statuses with
/// core's own table rather than a hand-synced copy. Pure data.
#[pyfunction]
fn error_status_table(py: Python<'_>) -> Vec<(Bound<'_, PyType>, u16)> {
    ErrorCategory::ALL
        .iter()
        .map(|&category| (exception_type(py, category), category.http_status()))
        .collect()
}

/// seer-core's input and rate-limit contract (`seer_core::contract`) as a
/// dict: the length limits, the record-type token pattern, the error-text
/// cap, the fan-out concurrency default and ceiling, the bulk domain cap,
/// the heavy-lookup slots, and `rate_limits` mapping each cost class name to
/// its per-minute limit. Pure data.
#[pyfunction]
fn contract(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    use seer_core::contract as shared;

    let rate_limits = PyDict::new(py);
    for class in shared::CostClass::ALL {
        rate_limits.set_item(class.name(), class.per_minute())?;
    }
    let dict = PyDict::new(py);
    dict.set_item("domain_max_length", shared::DOMAIN_MAX_LENGTH)?;
    dict.set_item("nameserver_max_length", shared::NAMESERVER_MAX_LENGTH)?;
    dict.set_item("record_type_max_length", shared::RECORD_TYPE_MAX_LENGTH)?;
    dict.set_item("record_type_pattern", shared::RECORD_TYPE_PATTERN)?;
    dict.set_item("message_max_length", shared::MESSAGE_MAX_LENGTH)?;
    dict.set_item("tld_token_pattern", shared::TLD_TOKEN_PATTERN)?;
    dict.set_item("concurrency_default", shared::CONCURRENCY_DEFAULT)?;
    dict.set_item("concurrency_max", shared::CONCURRENCY_MAX)?;
    dict.set_item("bulk_domains_max", shared::BULK_DOMAINS_MAX)?;
    dict.set_item("heavy_slots", shared::HEAVY_SLOTS)?;
    dict.set_item("expiring_soon_days", shared::EXPIRING_SOON_DAYS)?;
    dict.set_item("audit_checks_max_length", shared::AUDIT_CHECKS_MAX_LENGTH)?;
    dict.set_item("rate_limits", rate_limits)?;
    Ok(dict)
}

/// `msg` made safe for the wire by seer-core's `contract::clean_message`:
/// control characters removed, then capped in length. Pure.
#[pyfunction]
fn clean_message(msg: &str) -> String {
    seer_core::contract::clean_message(msg)
}

/// Generates the single-argument bindings that make one core call and return
/// its serialized result. `$call` runs inside the runtime, so a client static
/// it names is built there on first use, with the GIL released.
macro_rules! call_fn {
    ($(
        $(#[$meta:meta])*
        $name:ident($arg:ident: $ty:ty) => $call:expr;
    )*) => {$(
        $(#[$meta])*
        #[pyfunction]
        fn $name<'py>(py: Python<'py>, $arg: $ty) -> PyResult<Bound<'py, PyAny>> {
            let response = run_async(py, async move { $call.await })?;
            to_py(py, &response)
        }
    )*};
}

call_fn! {
    /// Smart registration lookup: RDAP and WHOIS raced, RDAP preferred,
    /// with an availability fallback. Returns a dict whose `source` says
    /// which answered (`rdap`, `whois` or `available`) and whose `data`
    /// holds that answer.
    lookup(domain: String) => SMART_LOOKUP.lookup(&domain);
    /// Query the domain's registry WHOIS server (following a referral to
    /// the registrar's server). Returns the parsed response as a dict,
    /// `raw_response` included.
    whois(domain: String) => WHOIS_CLIENT.lookup(&domain);
    /// Look up a domain's RDAP record at its registry (found through the
    /// IANA bootstrap). Returns the RDAP response as a dict.
    rdap_domain(domain: String) => RDAP_CLIENT.lookup_domain(&domain);
    /// Look up the RDAP record of an IPv4 or IPv6 address at its regional
    /// registry. Returns the RDAP response as a dict.
    rdap_ip(ip: String) => RDAP_CLIENT.lookup_ip(&ip);
    /// Look up RDAP data for a domain, IP address or ASN. The shape of
    /// `query` picks the lookup:
    ///
    /// - an IPv4 or IPv6 address (8.8.8.8, 2606:4700:4700::1111): IP lookup
    /// - AS15169 or as15169, with no dots: ASN lookup
    /// - anything else: domain lookup (so as1234.io stays a domain)
    ///
    /// Returns the RDAP response as a dict. seer.rdap is the same function.
    rdap_auto(query: String) => seer_core::rdap::auto_lookup(&RDAP_CLIENT, &query);
    /// Check a host's HTTPS and plain HTTP answers, its certificate, its
    /// DNS, its CAA policy and the domain's registration expiry. Returns a
    /// dict (`http_status`, `plain_http`, `certificate`,
    /// `domain_expiration`, `dns_resolution`, ...).
    status(domain: String) => STATUS_CLIENT.check(&domain);
    /// Whether a domain can be registered. Returns a dict with
    /// `available`, a `confidence` and the `method` that decided it.
    availability(domain: String) => AVAILABILITY_CHECKER.check(&domain);
    /// Enumerate a domain's subdomains from Certificate Transparency logs.
    /// Returns a dict with the `subdomains` found and the `source` that
    /// answered.
    subdomains(domain: String) => SUBDOMAIN_ENUMERATOR.enumerate(&domain);
    /// Inspect a host's TLS certificate chain. Returns a dict with the
    /// `chain`, `san_names` and `is_valid`, which covers the date range
    /// only (the chain's trust is reported, not verified).
    ssl(domain: String) => SSL_CHECKER.check(&domain);
    /// Check a domain's DNSSEC chain (DS at the parent, DNSKEY, signatures).
    /// Returns the report as a dict with a `status` and its `issues`.
    dnssec(domain: String) => DNSSEC_CHECKER.check(&domain);
    /// Compare a domain's NS delegation at the parent zone with the zone's
    /// own NS set, and check each nameserver answers for it. Returns the
    /// report as a dict; `source` is `registry-rdap` when no parent server
    /// answered and the registry's RDAP record was used instead (no
    /// nameserver is probed then).
    delegation(domain: String) => DELEGATION_CHECKER.check(&domain);
    /// Read a domain's email security posture: SPF, DMARC, MTA-STS,
    /// TLS-RPT, BIMI and DANE. Returns the report as a dict.
    posture(domain: String) => seer_core::lookup_email_posture(&DNS_RESOLVER, &domain, None);
    /// Fetch a host's HTTPS response headers and grade its security
    /// headers. Returns the report as a dict.
    headers(domain: String)
        => seer_core::audit_headers(&domain, seer_core::DEFAULT_HEADER_TIMEOUT);
    /// CAA policy for a domain. The input goes to core as given: normalizing
    /// it is core's job (a presentation-layer `normalize_domain` here dropped
    /// `www.`, which has its own CAA answer).
    caa(domain: String) => seer_core::caa::lookup_caa(&DNS_RESOLVER, &domain, None);
    /// Check a domain, its web addresses and its mail hosts against DNS
    /// blocklists. Returns the report as a dict; `listed` is true when any
    /// list answered with a listing, and lists that refused the query are
    /// in `unavailable`.
    blocklist(domain: String) => seer_core::check_blocklists(&DNS_RESOLVER, &domain, None);
    /// Origin AS, announced prefix and RPKI validity for a domain's web,
    /// mail and nameserver addresses. Returns the report as a dict.
    routing(domain: String) => ROUTING_CHECKER.check(&domain);
    /// Find who to report a domain to. `target` is a domain, a host, a
    /// URL or an IP address. Returns a dict whose `contacts` list holds the registrar's abuse
    /// contact and the networks behind the web address, the first
    /// nameserver and the first mail host, each with `roles`, `name`,
    /// `email` and `phone` where the registry publishes them.
    abuse(target: String) => ABUSE_LOOKUP.lookup(&target);
    /// Classify what a domain is used for. Returns a dict whose `use` is
    /// one of `for-sale`, `parked`, `redirect`, `live`, `error` or
    /// `no-web`, with the `evidence` behind it.
    parked(domain: String) => PARKING_CHECKER.check(&domain);
    /// Name the providers behind a domain's DNS, mail and web. Returns a
    /// dict whose `layers` each carry `providers`, the `hosts` read and
    /// the announcing `network`.
    stack(domain: String) => STACK_CHECKER.check(&domain);
    /// Read a host's HTTPS (SVCB) records and `Alt-Svc` header. Returns a
    /// dict with the `bindings` and whether HTTP/3 (`http3_in_dns`,
    /// `http3_in_alt_svc`) and ECH (`ech`) are advertised.
    https_service(domain: String) => SERVICE_CHECKER.check(&domain);
}

/// Graded security audit across email, web, TLS, DNS, takeover and
/// registration. Returns the report as a dict; `passed` is the gate
/// (graded, no critical finding).
///
/// `only` and `skip` are lists of check names as the report's `runs` list
/// them ("tls.cipher") or category names ("email"); an unknown name raises
/// ValueError. `third_party=False` leaves out the checks that ask outside
/// reputation and routing services about the domain's addresses (DNS
/// blocklists, RPKI). `format="sarif"` returns the report as a SARIF 2.1.0
/// dict and `format="junit"` as a JUnit XML string; `"json"` or None
/// returns the report dict.
///
/// `with_checks` names opt-in checks to run too (`tls.ct-issuers`,
/// `web.exposure`, or `"all"`). The active probes are never run from
/// Python: one named here is reported as not run.
#[pyfunction]
#[pyo3(signature = (domain, only = None, skip = None, third_party = true, format = None, with_checks = None))]
fn audit<'py>(
    py: Python<'py>,
    domain: String,
    only: Option<Vec<String>>,
    skip: Option<Vec<String>>,
    third_party: bool,
    format: Option<String>,
    with_checks: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyAny>> {
    // "json" is the name REST and MCP give the default; it means None here.
    let format = format.filter(|f| f != "json");
    if !matches!(format.as_deref(), None | Some("sarif" | "junit")) {
        return Err(PyValueError::new_err(
            "format must be \"json\", \"sarif\", \"junit\" or None",
        ));
    }
    let options = seer_core::AuditOptions {
        fail_under: None,
        only: only.unwrap_or_default(),
        skip: skip.unwrap_or_default(),
        no_third_party: !third_party,
        with: with_checks.unwrap_or_default(),
        // seer-api serves strangers through these bindings: no active probes.
        allow_active: false,
    };
    let report = run_async(py, async move { AUDITOR.audit(&domain, options).await })?;
    match format.as_deref() {
        Some("sarif") => json_to_python(py, &report.to_sarif()),
        Some("junit") => Ok(report.to_junit().into_pyobject(py)?.into_any()),
        _ => to_py(py, &report),
    }
}

/// Look up RDAP data for an Autonomous System Number (0 to 4294967295).
/// An out-of-range number raises ValueError.
#[pyfunction]
fn rdap_asn<'py>(
    py: Python<'py>,
    #[pyo3(from_py_with = int_arg)] asn: i64,
) -> PyResult<Bound<'py, PyAny>> {
    let asn = u32::try_from(asn).map_err(|_| {
        PyValueError::new_err(format!("asn must be between 0 and 4294967295 (got {asn})"))
    })?;
    let response = run_async(py, async move { RDAP_CLIENT.lookup_asn(asn).await })?;
    to_py(py, &response)
}

/// Query one DNS record type the way `dig` does and return the whole
/// response as a dict:
///
/// - name: the normalized name queried (for a PTR query on an IP address,
///   its reverse name, e.g. 1.2.0.192.in-addr.arpa)
/// - record_type: the type queried
/// - server: the nameserver exactly as given, or None for the default
///   upstream (Google Public DNS) or when answered_locally
/// - answered_locally: True for a special-use name (localhost,
///   127.in-addr.arpa, .invalid, .onion, ...) that the resolver answers
///   itself, without asking any server
/// - status: the response code: "NOERROR", "NXDOMAIN" (the name does not
///   exist), "SERVFAIL", "REFUSED", ...
/// - flags: the header flags the response set, e.g. ["qr", "rd", "ra"],
///   whatever its status; empty only when answered_locally
/// - answers: the CNAME chain first, then the records, each under its own
///   owner name, exactly as the server sent them. NOERROR with no records
///   of the type is NODATA: the name exists but has none — unless "aa" is
///   not among the flags and authority holds only NS records (no SOA):
///   that is a referral from a server that is not authoritative for the
///   name and does not recurse, which says nothing about existence. Behind
///   a CNAME chain, NXDOMAIN or NODATA is about the chain's last target: a
///   dangling CNAME is NXDOMAIN with the chain in answers
/// - authority: the AUTHORITY section: the SOA of a negative answer, when
///   the server sent one, or the NS records a referral points to
/// - wildcard: for a name below its registrable domain (www.example.com,
///   not example.com), whether a random sibling name also resolves
///   (present) and to the same records (matches_answer); otherwise None
/// - query_time_ms: time taken by the query
///
/// `nameserver` is an IP or hostname with an optional port (UDP),
/// `tls://host[:port]` or `https://host[:port][/path]`. ANY queries the
/// common types concurrently and merges their answers. NXDOMAIN, NODATA,
/// SERVFAIL and REFUSED are results, not exceptions. Invalid input raises
/// ValueError; a query that got no response, or a private or reserved
/// nameserver, raises RuntimeError.
#[pyfunction]
#[pyo3(signature = (domain, record_type = "A", nameserver = None))]
fn dig<'py>(
    py: Python<'py>,
    domain: String,
    record_type: &str,
    nameserver: Option<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let rt_parsed = parse_record_type(record_type)?;

    let result = run_async(py, async move {
        DNS_RESOLVER
            .query(&domain, rt_parsed, nameserver.as_deref())
            .await
    })?;

    to_py(py, &result)
}

/// Trace how a name resolves, the way `dig +trace` does: start at the root
/// servers, ask one server of each zone directly (recursion off) and follow
/// its referral down, until a server answers or reports NXDOMAIN or NODATA.
/// A CNAME answer is reported, not followed. Returns a dict:
///
/// - name, record_type: the normalized name and the type traced
/// - hops: one per delegation level, root first; each has zone, server,
///   address, query_time_ms, status, authoritative (the AA flag),
///   referral_zone and referral (the zone and NS names the server delegated
///   to; None and empty when it did not refer onward), answers and
///   failed_servers (servers of that zone that did not give a usable
///   response, with the reason)
/// - status, answers: the last hop's
/// - error: why the walk stopped before a final response (no server of a
///   zone responded, an upward or sideways referral, too many levels, or
///   the walk ran out of its six DNS timeouts), or None. A walk that
///   stopped early can end on a hop that still has a referral_zone: the
///   referral it refused, or the one it could not follow. Check error, not
///   the last hop's referral_zone, to tell whether the walk finished.
///
/// record_type is any single type; ANY raises ValueError, since it is a
/// fan-out over several queries. Private or reserved server addresses are
/// never queried. Invalid input raises ValueError, and RuntimeError is
/// raised when no root server responds.
#[pyfunction]
#[pyo3(signature = (domain, record_type = "A"))]
fn dns_trace<'py>(
    py: Python<'py>,
    domain: String,
    record_type: &str,
) -> PyResult<Bound<'py, PyAny>> {
    let rt_parsed = parse_record_type(record_type)?;

    let trace = run_async(
        py,
        async move { DNS_TRACER.trace(&domain, rt_parsed).await },
    )?;

    to_py(py, &trace)
}

/// Ask public resolvers around the world for one record type and compare
/// their answers. Returns a dict with each server's `results`, the
/// `consensus_values`, the `inconsistencies` and `propagation_percentage`
/// (the share of all servers agreeing with the consensus).
#[pyfunction]
#[pyo3(signature = (domain, record_type = "A"))]
fn propagation<'py>(
    py: Python<'py>,
    domain: String,
    record_type: &str,
) -> PyResult<Bound<'py, PyAny>> {
    let rt_parsed = parse_record_type(record_type)?;

    let response = run_async(py, async move {
        PROPAGATION_CHECKER.check(&domain, rt_parsed).await
    })?;
    to_py(py, &response)
}

use seer_core::contract::CONCURRENCY_MAX as MAX_CONCURRENCY;

/// Extracts an integer argument, so that one too large for `i64` raises the
/// `ValueError` every other out-of-range value does instead of PyO3's
/// `OverflowError` (`rdap_asn(2**64)`); the caller's range check then never
/// sees it. Anything that is not an integer keeps PyO3's `TypeError`.
fn int_arg(value: &Bound<'_, PyAny>) -> PyResult<i64> {
    value.extract::<i64>().map_err(|e| {
        if e.is_instance_of::<pyo3::exceptions::PyOverflowError>(value.py()) {
            PyValueError::new_err("integer argument is out of range")
        } else {
            e
        }
    })
}

/// Validates a requested bulk concurrency. The bounds are intentionally
/// asymmetric: `> MAX_CONCURRENCY` is a hard ceiling and is *rejected* (a DoS
/// guard — see issue #58), whereas `0` is a nonsensical request that is quietly
/// *floored to 1* rather than erroring, so a caller that derives concurrency
/// from arithmetic (e.g. `len / chunk`) can't accidentally deadlock on a
/// zero-permit semaphore. Taken as `i64` so a negative value raises this
/// `ValueError` rather than PyO3's `OverflowError` for an unsigned parameter.
fn validate_concurrency(concurrency: i64) -> PyResult<usize> {
    match usize::try_from(concurrency) {
        Ok(c) if c <= MAX_CONCURRENCY => Ok(c.max(1)),
        _ => Err(PyValueError::new_err(format!(
            "concurrency must be between 0 and {MAX_CONCURRENCY} (got {concurrency})"
        ))),
    }
}

/// Refuses a `bulk_*` list longer than the shared cap. The binding is the
/// real trust boundary for direct seer-py and MCP callers, which bypass the
/// REST router, so it rejects oversized lists up front instead of buffering an
/// unbounded `Vec` / JSON value / Python object graph (issue #58).
fn validate_domains(domains: &[String]) -> PyResult<()> {
    use seer_core::contract::BULK_DOMAINS_MAX;

    if domains.len() > BULK_DOMAINS_MAX {
        return Err(PyValueError::new_err(format!(
            "too many domains: {} (max {})",
            domains.len(),
            BULK_DOMAINS_MAX
        )));
    }
    Ok(())
}

/// Internal progress event carried from the Tokio workers (where
/// `ProgressCallback` fires) to the dedicated OS thread that actually
/// invokes the Python callable.
struct ProgressEvent {
    completed: usize,
    total: usize,
    domain: String,
}

/// Decoupling pipe between seer-core's `ProgressCallback` (called from
/// Tokio worker threads) and the Python callable supplied by the caller.
///
/// Rationale: if the Python callable itself blocks — or even just yields
/// GIL contention — a closure that acquires the GIL directly from a Tokio
/// worker can deadlock the runtime. The GIL-holding thread may be waiting
/// on a Tokio task that cannot make progress because every worker is
/// parked behind `Python::with_gil`. Bulk runs with `n` domains under
/// high concurrency turn this into an `O(n)` pile-up.
///
/// Instead we post lightweight events to a bounded `sync_channel`. A
/// single dedicated OS thread drains the channel and holds the GIL only
/// while invoking the callback. Tokio workers never touch Python.
///
/// Progress is advisory, so if the channel is full we drop the event
/// rather than back-pressuring the Tokio worker.
///
/// Lifecycle: the pipe is kept alive by an `Arc` captured in the
/// `ProgressCallback` closure returned from `build_progress_callback`.
/// When seer-core drops that callback at the end of the bulk run, the
/// `Arc` refcount drops to zero, the sender is dropped, the channel
/// closes, `rx.recv()` returns `Err`, and the drainer thread exits.
struct ProgressPipe {
    /// Wrapped in `Option` so `Drop` can take ownership and drop the
    /// sender *before* joining the drainer — otherwise the drainer would
    /// block forever on `rx.recv()`.
    tx: Option<std::sync::mpsc::SyncSender<ProgressEvent>>,
    /// Drainer thread handle. Joined on drop so all queued events fire
    /// before the bulk call returns to Python. Option so `Drop::drop`
    /// can take ownership.
    drainer: Option<std::thread::JoinHandle<()>>,
}

impl ProgressPipe {
    /// Construct the pipe and spawn the drainer thread.
    ///
    /// Returns `Err` if the OS refuses to spawn the drainer (typically
    /// resource exhaustion). Propagating this as a `PyErr` is mandatory:
    /// every other `block_on` in this module is wrapped in `catch_unwind`
    /// because a panic unwinding across the FFI boundary is UB. An
    /// `.expect()` here would bypass that protection and abort the Python
    /// process on a transient failure.
    fn new(py_cb: Py<PyAny>) -> Result<Self, PyErr> {
        // Bounded channel. 1024 is deep enough to smooth over brief GIL
        // contention but shallow enough that a pathologically slow
        // callback causes `try_send` to drop events rather than ballooning
        // memory.
        let (tx, rx) = std::sync::mpsc::sync_channel::<ProgressEvent>(1024);
        let drainer = std::thread::Builder::new()
            .name("seer-progress-drainer".to_string())
            .spawn(move || {
                // Blocks holding no resources until an event arrives or
                // the last sender is dropped (= pipe teardown).
                while let Ok(ev) = rx.recv() {
                    Python::attach(|py| {
                        let bound = py_cb.bind(py);
                        if let Err(err) = bound.call1((ev.completed, ev.total, ev.domain)) {
                            // A callback raising is not fatal: log and
                            // keep draining so later events still fire.
                            tracing::warn!(
                                error = %err,
                                "bulk progress callback raised; ignoring",
                            );
                        }
                    });
                }
            })
            .map_err(|e| {
                PyRuntimeError::new_err(format!("failed to spawn progress drainer thread: {e}"))
            })?;
        Ok(Self {
            tx: Some(tx),
            drainer: Some(drainer),
        })
    }

    /// Non-blocking send. Drops the event if the channel is full or the
    /// drainer has exited — progress is advisory.
    fn send(&self, ev: ProgressEvent) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ev);
        }
    }
}

impl Drop for ProgressPipe {
    fn drop(&mut self) {
        // Close the channel first by dropping the sender; otherwise the
        // drainer's `rx.recv()` would block forever waiting on us.
        drop(self.tx.take());
        // Then wait for the drainer to process any still-queued events
        // and exit. We intentionally join so that callers observe all
        // callback invocations before `bulk_*` returns — otherwise a
        // test that asserts "N events fired" would race with the drainer.
        if let Some(handle) = self.drainer.take() {
            // A raising callback is logged inside the loop; `join` fails
            // only if the drainer panicked, which is logged here rather
            // than failing the bulk run.
            if let Err(e) = handle.join() {
                tracing::warn!(?e, "progress drainer thread panicked during teardown");
            }
        }
    }
}

/// Converts an optional Python callable into a Rust `ProgressCallback`.
///
/// The returned callback posts to a `ProgressPipe` and never touches the
/// GIL, so Tokio workers cannot deadlock on GIL contention when the
/// Python callback is slow. See [`ProgressPipe`] for the full rationale.
///
/// Returns `Err` if pipe construction fails (e.g. the OS refuses to spawn
/// the drainer thread). Callers propagate the error with `?` so the Python
/// caller sees a `RuntimeError` rather than a panic across FFI.
fn build_progress_callback(
    progress: Option<Py<PyAny>>,
) -> PyResult<Option<seer_core::bulk::ProgressCallback>> {
    match progress {
        None => Ok(None),
        Some(py_cb) => {
            // `Arc` so the pipe (which owns the drainer thread) lives as
            // long as the callback itself. When the executor drops this
            // Box at the end of the bulk run, the Arc's refcount hits
            // zero, the ProgressPipe drops, the sender closes, and the
            // drainer exits.
            let pipe = std::sync::Arc::new(ProgressPipe::new(py_cb)?);
            Ok(Some(
                Box::new(move |completed: usize, total: usize, domain: &str| {
                    pipe.send(ProgressEvent {
                        completed,
                        total,
                        domain: domain.to_string(),
                    });
                }) as seer_core::bulk::ProgressCallback,
            ))
        }
    }
}

/// Runs a prepared batch on a fresh executor and returns its serialized
/// results. Deliberately non-generic, so the executor future is instantiated
/// once rather than per binding.
fn execute_bulk<'py>(
    py: Python<'py>,
    operations: Vec<BulkOperation>,
    concurrency: usize,
    progress: Option<Py<PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let executor = BulkExecutor::new().with_concurrency(concurrency);
    let cb = build_progress_callback(progress)?;
    let result = run_async_infallible(py, async move { executor.execute(operations, cb).await })?;
    to_py(py, &result)
}

/// Validates a bulk call's domain count and concurrency, then runs one
/// operation per domain.
fn run_bulk<'py>(
    py: Python<'py>,
    domains: Vec<String>,
    concurrency: i64,
    progress: Option<Py<PyAny>>,
    op: impl Fn(String) -> BulkOperation,
) -> PyResult<Bound<'py, PyAny>> {
    validate_domains(&domains)?;
    let concurrency = validate_concurrency(concurrency)?;
    let operations = domains.into_iter().map(op).collect();
    execute_bulk(py, operations, concurrency, progress)
}

/// Generates the `bulk_*` bindings whose operation needs only the domain.
/// Their `concurrency = 10` repeats `contract::CONCURRENCY_DEFAULT` as a
/// literal so `help()` shows the number; the assert below pins the two.
macro_rules! bulk_fn {
    ($($(#[$meta:meta])* $name:ident => $variant:ident;)*) => {$(
        $(#[$meta])*
        ///
        /// `domains` holds at most 100 names; `concurrency` (1 to 50, 0 is
        /// read as 1) is how many run at once. `progress`, when given, is
        /// called as `progress(completed, total, domain)` after each one.
        /// Returns a list with one dict per domain: `success`, `data`,
        /// `error`, `duration_ms` and the `operation`.
        #[pyfunction]
        #[pyo3(signature = (domains, concurrency = 10, *, progress = None))]
        fn $name<'py>(
            py: Python<'py>,
            domains: Vec<String>,
            #[pyo3(from_py_with = int_arg)] concurrency: i64,
            progress: Option<Py<PyAny>>,
        ) -> PyResult<Bound<'py, PyAny>> {
            run_bulk(py, domains, concurrency, progress, |domain| {
                BulkOperation::$variant { domain }
            })
        }
    )*};
}

const _: () = assert!(seer_core::contract::CONCURRENCY_DEFAULT == 10);

bulk_fn! {
    /// `seer.lookup` for each of many domains.
    bulk_lookup => Lookup;
    /// `seer.whois` for each of many domains.
    bulk_whois => Whois;
    /// `seer.status` for each of many domains.
    bulk_status => Status;
    /// `seer.ssl` for each of many domains.
    bulk_ssl => Ssl;
    /// `seer.availability` for each of many domains.
    bulk_availability => Avail;
    /// `seer.info` for each of many domains.
    bulk_info => Info;
}

/// `seer.dig`'s query of one record type for each of many domains.
///
/// `domains` holds at most 100 names; `concurrency` (1 to 50, 0 is read as
/// 1) is how many run at once. `progress`, when given, is called as
/// `progress(completed, total, domain)` after each one. Returns a list with
/// one dict per domain: `success`, `data`, `error`, `duration_ms` and the
/// `operation`.
#[pyfunction]
#[pyo3(signature = (domains, record_type = "A", concurrency = 10, *, progress = None))]
fn bulk_dig<'py>(
    py: Python<'py>,
    domains: Vec<String>,
    record_type: &str,
    #[pyo3(from_py_with = int_arg)] concurrency: i64,
    progress: Option<Py<PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let record_type = parse_record_type(record_type)?;
    run_bulk(py, domains, concurrency, progress, |domain| {
        BulkOperation::Dns {
            domain,
            record_type,
        }
    })
}

/// `seer.propagation` for each of many domains. Its `concurrency`
/// defaults to 5, not 10: each check asks every public resolver.
///
/// `domains` holds at most 100 names; `concurrency` (1 to 50, 0 is read as
/// 1) is how many run at once. `progress`, when given, is called as
/// `progress(completed, total, domain)` after each one. Returns a list with
/// one dict per domain: `success`, `data`, `error`, `duration_ms` and the
/// `operation`.
#[pyfunction]
#[pyo3(signature = (domains, record_type = "A", concurrency = 5, *, progress = None))]
fn bulk_propagation<'py>(
    py: Python<'py>,
    domains: Vec<String>,
    record_type: &str,
    #[pyo3(from_py_with = int_arg)] concurrency: i64,
    progress: Option<Py<PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let record_type = parse_record_type(record_type)?;
    run_bulk(py, domains, concurrency, progress, |domain| {
        BulkOperation::Propagation {
            domain,
            record_type,
        }
    })
}

/// Scan a domain's subdomains (from Certificate Transparency logs) for
/// takeover exposure: CNAMEs to a provider that no longer serves them.
/// `concurrency` (1 to 50) is how many subdomains are checked at once.
/// Returns the report as a dict.
#[pyfunction]
#[pyo3(signature = (domain, concurrency = 10))]
fn takeover<'py>(
    py: Python<'py>,
    domain: String,
    #[pyo3(from_py_with = int_arg)] concurrency: i64,
) -> PyResult<Bound<'py, PyAny>> {
    let concurrency = validate_concurrency(concurrency)?;
    let response = run_async(py, async move {
        let result = SUBDOMAIN_ENUMERATOR.enumerate(&domain).await?;
        seer_core::scan_takeover(
            &DNS_RESOLVER,
            &result.domain,
            result.subdomains,
            concurrency,
            seer_core::DEFAULT_TAKEOVER_TIMEOUT,
        )
        .await
    })?;
    to_py(py, &response)
}

/// Generate look-alike domains (homoglyphs, typos, transpositions) and
/// look each one up to see which are registered. `concurrency` (1 to 50)
/// is how many lookups run at once. Returns the report as a dict.
#[pyfunction]
#[pyo3(signature = (domain, concurrency = 10))]
fn confusables<'py>(
    py: Python<'py>,
    domain: String,
    #[pyo3(from_py_with = int_arg)] concurrency: i64,
) -> PyResult<Bound<'py, PyAny>> {
    let concurrency = validate_concurrency(concurrency)?;
    let response = run_async(py, async move {
        seer_core::find_confusables(&SMART_LOOKUP, &domain, concurrency).await
    })?;
    to_py(py, &response)
}

/// `seer.subdomains`, with each name resolved and classified (live,
/// dangling CNAME, provider). `concurrency` (1 to 50) is how many are
/// resolved at once. Returns the classified list as a dict.
#[pyfunction]
#[pyo3(signature = (domain, concurrency = 10))]
fn subdomains_classify<'py>(
    py: Python<'py>,
    domain: String,
    #[pyo3(from_py_with = int_arg)] concurrency: i64,
) -> PyResult<Bound<'py, PyAny>> {
    let concurrency = validate_concurrency(concurrency)?;
    let response = run_async(py, async move {
        let result = SUBDOMAIN_ENUMERATOR.enumerate(&domain).await?;
        Ok::<_, SeerError>(
            seer_core::classify_subdomains(
                &DNS_RESOLVER,
                &result.domain,
                result.subdomains,
                concurrency,
            )
            .await,
        )
    })?;
    to_py(py, &response)
}

/// Ask two nameservers for the same record type and compare their
/// answers. `server_a` and `server_b` take the specs `dig`'s `nameserver`
/// does. Returns a dict with each side's records and whether they match.
#[pyfunction]
fn dns_compare<'py>(
    py: Python<'py>,
    domain: String,
    record_type: &str,
    server_a: String,
    server_b: String,
) -> PyResult<Bound<'py, PyAny>> {
    let rt_parsed = parse_record_type(record_type)?;

    let response = run_async(py, async move {
        DNS_COMPARATOR
            .compare(&domain, rt_parsed, &server_a, &server_b)
            .await
    })?;

    to_py(py, &response)
}

/// Watch one record type over time: `iterations` lookups (at most 100),
/// `interval_minutes` apart, 60 minutes in all at most. Returns a dict
/// with every iteration's records and what changed. One call runs at a
/// time (a second raises RuntimeError); `seer.cancel_follow()` stops it,
/// and so does Ctrl-C.
#[pyfunction]
#[pyo3(signature = (domain, record_type="A", nameserver=None, iterations=3, interval_minutes=1.0))]
fn dns_follow<'py>(
    py: Python<'py>,
    domain: String,
    record_type: &str,
    nameserver: Option<String>,
    #[pyo3(from_py_with = int_arg)] iterations: i64,
    interval_minutes: f64,
) -> PyResult<Bound<'py, PyAny>> {
    // Refuse concurrent calls before touching any shared state — a second
    // call would overwrite the global cancel sender, silently orphaning the
    // first call's ability to be cancelled. The guard releases on return.
    let _active = FollowActiveGuard::acquire()?;

    let rt_parsed = parse_record_type(record_type)?;
    // `i64` so a negative count is this ValueError, not an OverflowError.
    let iterations = usize::try_from(iterations).map_err(|_| {
        PyValueError::new_err(format!("iterations must be >= 0 (got {iterations})"))
    })?;

    // Validate iteration/interval via core; this rejects NaN/inf/negative and
    // enforces the per-interval cap (<= 60 minutes).
    let config = FollowConfig::new(iterations, interval_minutes).map_err(|e| seer_err_to_py(&e))?;

    // Binding-specific caps, intentionally STRICTER than `FollowConfig`'s core
    // limits (10_000 iterations / 60-min interval): seer-py drives a single
    // shared, process-wide Tokio runtime, so an over-long follow would block it
    // for every other caller. These are not redundant with the core caps — do
    // not "deduplicate" them away; they bound total wall-clock on the shared
    // runtime, which the core (used by the CLI's own runtime) does not.
    const MAX_ITERATIONS: usize = 100;
    if iterations > MAX_ITERATIONS {
        return Err(PyValueError::new_err(format!(
            "iterations must be <= {} (got {})",
            MAX_ITERATIONS, iterations
        )));
    }
    let total_minutes = iterations as f64 * interval_minutes;
    const MAX_TOTAL_MINUTES: f64 = 60.0;
    if total_minutes > MAX_TOTAL_MINUTES {
        return Err(PyValueError::new_err(format!(
            "Total follow duration ({:.0} minutes) exceeds maximum of {:.0} minutes. Reduce iterations or interval.",
            total_minutes, MAX_TOTAL_MINUTES
        )));
    }

    // Install a fresh cancellation channel for this call so that any previous
    // `cancel_follow()` signals do not affect it. Use `lock_follow` rather
    // than `.expect` so a prior panic cannot permanently break the endpoint.
    let cancel_rx = {
        let (tx, rx) = watch::channel(false);
        let mut slot = lock_follow();
        *slot = tx;
        rx
    };

    let response = run_interruptible(py, async move {
        DNS_FOLLOWER
            .follow(
                &domain,
                rt_parsed,
                nameserver.as_deref(),
                config,
                None,
                Some(cancel_rx),
            )
            .await
    });

    // Reset the global sender so stale `cancel_follow()` calls after this
    // invocation returns do not affect a subsequent call that happens to race
    // before it installs its own sender.
    {
        let (tx, _rx) = watch::channel(false);
        let mut slot = lock_follow();
        *slot = tx;
    }

    let response = response?;
    to_py(py, &response)
}

/// Signal the currently-running `dns_follow` call (if any) to cancel.
///
/// This is a best-effort signal: the call will return on its next cancellation
/// check point (between DNS lookups or while sleeping between iterations).
/// If no `dns_follow` is currently running, this is a no-op.
///
/// Intentionally does not acquire `FollowActiveGuard`: its purpose is to
/// interrupt a running `dns_follow`, so it must be callable concurrently with
/// one.
#[pyfunction]
fn cancel_follow() -> PyResult<()> {
    let slot = lock_follow();
    let _ = slot.send(true);
    Ok(())
}

/// Compare two domains side by side: `registration`, `dns` and `ssl`, from
/// a lookup and a status check of each. Returns the comparison as a dict;
/// a check that failed is named in `errors`, its fields left empty.
#[pyfunction]
fn diff<'py>(py: Python<'py>, domain_a: String, domain_b: String) -> PyResult<Bound<'py, PyAny>> {
    let response = run_async(
        py,
        async move { DOMAIN_DIFFER.diff(&domain_a, &domain_b).await },
    )?;
    to_py(py, &response)
}

/// `seer.lookup`'s answer as one flat dict of the common fields
/// (registrar, dates, status, nameservers, contacts), RDAP and WHOIS
/// merged.
#[pyfunction]
fn info<'py>(py: Python<'py>, domain: String) -> PyResult<Bound<'py, PyAny>> {
    let lookup_result = run_async(py, async move { SMART_LOOKUP.lookup(&domain).await })?;
    let domain_info = seer_core::domain_info::DomainInfo::from_lookup_result(&lookup_result);
    to_py(py, &domain_info)
}

/// Look up information about a TLD: WHOIS server, RDAP endpoint, registry
/// URL, and classification (generic/country-code/sponsored/infrastructure).
///
/// Accepts the TLD with or without a leading dot (e.g. "com" or ".com").
/// The WHOIS server / registry URL / classification come from the embedded
/// TLD map; the RDAP URL requires the IANA bootstrap data (async network
/// call, cached 24h) and is `None` when the bootstrap is unavailable.
#[pyfunction]
fn tld_info<'py>(py: Python<'py>, tld: String) -> PyResult<Bound<'py, PyAny>> {
    // `lookup_tld` is infallible: unknown TLDs yield a TldInfo with None
    // fields rather than an error.
    let info = run_async_infallible(py, async move { seer_core::lookup_tld(&tld).await })?;
    to_py(py, &info)
}

/// Return the full catalog of TLDs seer knows about (sorted, deduplicated).
/// Purely embedded data — no network access.
#[pyfunction]
fn all_tlds() -> Vec<String> {
    seer_core::all_tlds()
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Return every DNS record type `dig`/`propagation` accept, in canonical
/// order. Purely embedded data — no network access.
///
/// Exists so Python surfaces (the MCP tool schema, in particular) can render
/// the list instead of hand-mirroring it: the MCP schema had drifted to 13 of
/// 16 types, leaving NAPTR/TLSA/SSHFP queryable but undiscoverable by the AI
/// clients that read it.
#[pyfunction]
fn record_types() -> Vec<String> {
    RecordType::ALL_NAMES
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Maximum recursion depth permitted when converting `serde_json::Value`
/// into a Python object graph.
///
/// An adversarial WHOIS or RDAP response could nest arrays or objects
/// deeply enough to overflow the thread stack during conversion, which
/// aborts the process unrecoverably. The cap surfaces the failure as a
/// catchable `UpstreamError` instead — the depth comes from response data,
/// never from the caller's input, so it is not a `ValueError` (which REST
/// would answer with 400 and MCP with "invalid input"). 128 levels is well above anything any
/// real-world registry response has ever contained.
const MAX_JSON_DEPTH: usize = 128;

/// Entry point for converting a `serde_json::Value` into a Python object.
/// Starts the recursion at depth 0; the inner helper enforces
/// [`MAX_JSON_DEPTH`].
fn json_to_python<'py>(py: Python<'py>, value: &serde_json::Value) -> PyResult<Bound<'py, PyAny>> {
    json_to_python_inner(py, value, 0)
}

fn json_to_python_inner<'py>(
    py: Python<'py>,
    value: &serde_json::Value,
    depth: usize,
) -> PyResult<Bound<'py, PyAny>> {
    // `>` (not `>=`): unlike `walk_depth` in `rdap/types.rs` (which only
    // recurses into entity arrays), this function visits EVERY node — the
    // leaf value of a structure nested MAX_JSON_DEPTH levels deep arrives
    // here with `depth == MAX_JSON_DEPTH`. The contract is that exactly
    // MAX_JSON_DEPTH nesting levels convert successfully, so only depths
    // beyond that are rejected (`tests/test_json_depth.py` pins both
    // boundaries).
    if depth > MAX_JSON_DEPTH {
        return Err(exceptions::UpstreamError::new_err(format!(
            "JSON structure exceeds max depth {MAX_JSON_DEPTH}"
        )));
    }
    match value {
        serde_json::Value::Null => Ok(py.None().into_bound(py)),
        serde_json::Value::Bool(b) => Ok(b.into_pyobject(py)?.to_owned().into_any()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Err(PyRuntimeError::new_err("Invalid number"))
            }
        }
        serde_json::Value::String(s) => Ok(s.into_pyobject(py)?.to_owned().into_any()),
        serde_json::Value::Array(arr) => {
            let list: Vec<Bound<'py, PyAny>> = arr
                .iter()
                .map(|v| json_to_python_inner(py, v, depth + 1))
                .collect::<PyResult<_>>()?;
            Ok(list.into_pyobject(py)?.into_any())
        }
        serde_json::Value::Object(obj) => {
            let dict = PyDict::new(py);
            for (k, v) in obj {
                dict.set_item(k, json_to_python_inner(py, v, depth + 1)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

/// Largest `depth` [`_json_to_python_nested_for_test`] will build: far past
/// [`MAX_JSON_DEPTH`] (so over-limit inputs still exercise the guard) yet
/// shallow enough that building and recursively dropping the value is safe
/// on any thread's stack.
const MAX_TEST_NESTING: usize = 1024;

/// Test hook: constructs a `serde_json::Value` with `depth` levels of
/// nested arrays and runs it through [`json_to_python`].
///
/// Used by `tests/test_json_depth.py` to verify the [`MAX_JSON_DEPTH`]
/// guard raises `UpstreamError` instead of overflowing the thread stack on
/// an adversarial payload.
///
/// This is a `#[pyfunction]` rather than a `#[cfg(test)]` Rust unit test
/// because `seer-py` is a `cdylib` crate — a Rust test binary would fail
/// to link against `libpython`. The function is prefixed with `_` to
/// signal that it is not part of the public API and is undocumented in
/// `__all__`.
///
/// `depth` is capped at [`MAX_TEST_NESTING`]: the hook ships in the release
/// module, and dropping a `serde_json::Value` is itself recursive, so an
/// uncapped `depth=10**6` overflowed the stack while freeing the value and
/// aborted the interpreter — the exact failure mode the depth guard exists
/// to prevent.
#[pyfunction]
fn _json_to_python_nested_for_test<'py>(
    py: Python<'py>,
    depth: usize,
) -> PyResult<Bound<'py, PyAny>> {
    if depth > MAX_TEST_NESTING {
        return Err(PyValueError::new_err(format!(
            "test nesting depth {depth} exceeds the hook's cap of {MAX_TEST_NESTING}"
        )));
    }
    let mut v = serde_json::Value::Null;
    for _ in 0..depth {
        v = serde_json::Value::Array(vec![v]);
    }
    json_to_python(py, &v)
}

/// Test hook: build a `RetryExhausted`-wrapped `SeerError` of the given
/// `kind` and raise it through [`seer_err_to_py`], so the Python suite can
/// pin the exception-type mapping without a live network failure.
///
/// A `#[pyfunction]` rather than a Rust unit test for the same reason as
/// [`_json_to_python_nested_for_test`]: `seer-py` is a `cdylib` crate and
/// cannot link libpython from a test binary.
#[pyfunction]
fn _raise_retry_exhausted_for_test(kind: &str) -> PyResult<()> {
    let inner = match kind {
        "timeout" => SeerError::Timeout("operation timed out".to_string()),
        "connection" => SeerError::WhoisConnectionFailed("connection refused".to_string()),
        "rate_limited" => SeerError::RateLimited("throttled".to_string()),
        "whois_server_not_found" => SeerError::WhoisServerNotFound("zz".to_string()),
        "dns" => SeerError::DnsError("SERVFAIL".to_string()),
        "upstream" => SeerError::RdapError("HTTP 503".to_string()),
        "lookup_failed" => SeerError::LookupFailed {
            domain: "example.com".to_string(),
            details: "all sources failed".to_string(),
            registry_url: "https://registry.test".to_string(),
        },
        "tls" => SeerError::SslError("handshake failed".to_string()),
        "config" => SeerError::ConfigError("bad value".to_string()),
        "other" => SeerError::Other("internal".to_string()),
        // Doubly wrapped: layered retries must still unwrap to the leaf type.
        "nested_timeout" => SeerError::RetryExhausted {
            attempts: 2,
            last_error: Box::new(SeerError::Timeout("operation timed out".to_string())),
        },
        other => {
            return Err(PyValueError::new_err(format!(
                "unknown test error kind: {other}"
            )))
        }
    };
    Err(seer_err_to_py(&SeerError::RetryExhausted {
        attempts: 3,
        last_error: Box::new(inner),
    }))
}

/// The bridge from Rust `log` records to Python `logging`: pyo3-log's
/// logger, with every message passed through
/// [`seer_core::contract::log_safe`] first. hickory logs each DNS query
/// name (the Spamhaus key among them), and seer-core's spans carry the
/// caller's raw input, so a record is cut of the key and kept to one line
/// before it reaches seer-api's, seer-mcp's or any Python program's log.
struct SafeLogger(pyo3_log::Logger);

impl log::Log for SafeLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.0.enabled(metadata)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.0.enabled(record.metadata()) {
            return;
        }
        let text = record.args().to_string();
        let text = seer_core::contract::log_safe(&text);
        self.0.log(
            &log::Record::builder()
                .metadata(record.metadata().clone())
                .args(format_args!("{text}"))
                .module_path(record.module_path())
                .file(record.file())
                .line(record.line())
                .build(),
        );
    }

    fn flush(&self) {
        self.0.flush();
    }
}

/// Installs [`SafeLogger`] as the process's `log` logger, at pyo3-log's
/// default filter (Debug: Python's logger levels decide), unless another
/// logger is already installed, which is left alone as `try_init` did.
fn install_logger() {
    let filter = log::LevelFilter::Debug;
    let logger = SafeLogger(pyo3_log::Logger::default().filter(filter));
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(filter);
    }
}

/// Test hook: logs `text` as a seer-core event would (a `tracing` event,
/// reaching `log` through tracing's `log` feature), so the Python suite can
/// check what the bridge hands to `logging`.
#[pyfunction]
fn _log_for_test(text: &str) {
    tracing::info!(target: "seer_core::test", "{text}");
}

/// The `seer._seer` extension module; `python/seer/__init__.py` re-exports
/// its public functions.
#[pymodule]
mod _seer {
    #[pymodule_export]
    use super::{
        _json_to_python_nested_for_test, _log_for_test, _raise_retry_exhausted_for_test, abuse,
        all_tlds, audit, availability, blocklist, bulk_availability, bulk_dig, bulk_info,
        bulk_lookup, bulk_propagation, bulk_ssl, bulk_status, bulk_whois, caa, cancel_follow,
        clean_message, confusables, contract, delegation, diff, dig, dns_compare, dns_follow,
        dns_trace, dnssec, error_status_table, headers, https_service, info, lookup,
        nameserver_target, normalize_host, parked, posture, propagation, rdap_asn, rdap_auto,
        rdap_domain, rdap_ip, record_types, routing, ssl, stack, status, subdomains,
        subdomains_classify, takeover, tld_info, validate_public_host, whois,
    };

    /// Forwards Rust `log` records into Python's `logging` — and `tracing`
    /// events too, via tracing's `log` feature, since no tracing subscriber
    /// is installed inside a Python process — through [`SafeLogger`]
    /// (`install_logger`). Runs once, at import; an already-installed
    /// logger is left alone.
    ///
    /// Also registers the typed exception classes (see `exceptions`).
    #[pymodule_init]
    fn init(m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
        use super::exceptions as ex;
        use pyo3::prelude::*;
        super::install_logger();
        let py = m.py();
        m.add("SeerError", py.get_type::<ex::SeerError>())?;
        m.add("RateLimitedError", py.get_type::<ex::RateLimitedError>())?;
        m.add(
            "WhoisServerNotFoundError",
            py.get_type::<ex::WhoisServerNotFoundError>(),
        )?;
        m.add("DnsError", py.get_type::<ex::DnsError>())?;
        m.add("UpstreamError", py.get_type::<ex::UpstreamError>())?;
        m.add("LookupFailedError", py.get_type::<ex::LookupFailedError>())?;
        m.add("ParseError", py.get_type::<ex::ParseError>())?;
        m.add("TlsError", py.get_type::<ex::TlsError>())?;
        m.add("ConfigError", py.get_type::<ex::ConfigError>())?;
        Ok(())
    }
}
