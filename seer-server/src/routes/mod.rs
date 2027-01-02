//! The route table: every operation the server exposes, in one place.
//!
//! [`routes`] is the single list of paths, tiers and handlers; the router,
//! the tier gate and the tests all read it. Handlers live in the sibling
//! modules by area and all have the same shape: edge checks, then one
//! seer-core call handed to `Call::respond`, which caches, bounds and times
//! it. Paths and JSON match seer-api's.

mod assessment;
mod dns;
mod intel;
mod probes;
mod registration;

use axum::routing::get;
use seer_core::contract::CostClass::{Heavy, Light, Moderate, Standard};

use crate::app::Route;
use crate::state::Deadline;

/// Every route the server exposes. Each cost class is the one whose limit
/// seer-api declares on the same route. Routes built with `Route::keyed`
/// need the API key; the rest are open when the server is public.
pub fn routes() -> Vec<Route> {
    vec![
        Route::public("/lookup/{domain}", Standard, get(registration::lookup)),
        Route::public("/whois/{domain}", Standard, get(registration::whois)),
        Route::public(
            "/rdap/domain/{domain}",
            Standard,
            get(registration::rdap_domain),
        ),
        Route::public("/rdap/ip/{ip}", Standard, get(registration::rdap_ip)),
        Route::public("/rdap/asn/{asn}", Standard, get(registration::rdap_asn)),
        Route::public(
            "/availability/{domain}",
            Light,
            get(registration::availability),
        ),
        Route::public("/tld/", Standard, get(registration::tld_list)),
        Route::public("/tld/{tld}", Light, get(registration::tld_info)),
        Route::public("/dns/{domain}/{record_type}", Light, get(dns::dig)),
        Route::public("/ssl/{domain}", Standard, get(probes::ssl)),
        Route::public("/status/{domain}", Moderate, get(probes::status)),
        Route::keyed("/info/{domain}", Light, get(registration::info)),
        Route::keyed("/dnssec/{domain}", Light, get(dns::dnssec)),
        Route::keyed("/delegation/{domain}", Standard, get(dns::delegation)),
        Route::keyed(
            "/propagation/{domain}/{record_type}",
            Moderate,
            get(dns::propagation),
        ),
        Route::keyed("/dns/trace/{domain}", Heavy, get(dns::trace)),
        Route::keyed("/dns/compare/{domain}", Standard, get(dns::compare)),
        Route::keyed("/subdomains/{domain}", Heavy, get(assessment::subdomains)),
        Route::keyed(
            "/diff/{domain_a}/{domain_b}",
            Standard,
            get(assessment::diff),
        ),
        Route::keyed("/caa/{domain}", Light, get(assessment::caa)),
        Route::keyed("/blocklist/{domain}", Moderate, get(assessment::blocklist)),
        Route::keyed("/routing/{domain}", Moderate, get(assessment::routing)),
        Route::keyed("/posture/{domain}", Standard, get(assessment::posture)),
        Route::keyed("/headers/{domain}", Moderate, get(assessment::headers)),
        Route::keyed("/audit/{domain}", Heavy, get(assessment::audit)).within(Deadline::Audit),
        Route::keyed("/takeover/{domain}", Heavy, get(assessment::takeover)),
        Route::keyed("/confusables/{domain}", Heavy, get(assessment::confusables)),
        Route::keyed("/abuse/{domain}", Moderate, get(intel::abuse)),
        Route::keyed("/parked/{domain}", Moderate, get(intel::parked)),
        Route::keyed("/stack/{domain}", Moderate, get(intel::stack)),
        Route::keyed("/svcb/{domain}", Moderate, get(intel::svcb)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::assemble;
    use crate::core::recording::RecordingCore;
    use crate::settings::Settings;
    use crate::state::{AppState, Clients};
    use crate::test_support::{get, get_with_key, KEY};
    use crate::tier::{Caller, Tier};
    use axum::http::StatusCode;
    use axum::Router;
    use seer_core::config::ServerConfig;
    use seer_core::SeerConfig;
    use std::time::{Duration, Instant};

    /// The real routes on a public server whose key is `k`.
    fn app() -> Router {
        let server = ServerConfig {
            public: true,
            ..ServerConfig::default()
        };
        let settings = Settings::new(&server, Some(KEY.to_string())).unwrap();
        let table = routes();
        let state = AppState::new(
            settings,
            Clients::from_config(&SeerConfig::default()),
            &table,
        );
        assemble(state, table)
    }

    #[test]
    fn only_these_routes_are_public() {
        // Making a route public is a deliberate edit here.
        let public: Vec<&str> = routes()
            .iter()
            .filter(|r| r.tier == Tier::Public)
            .map(|r| r.path)
            .collect();
        assert_eq!(
            public,
            [
                "/lookup/{domain}",
                "/whois/{domain}",
                "/rdap/domain/{domain}",
                "/rdap/ip/{ip}",
                "/rdap/asn/{asn}",
                "/availability/{domain}",
                "/tld/",
                "/tld/{tld}",
                "/dns/{domain}/{record_type}",
                "/ssl/{domain}",
                "/status/{domain}",
            ]
        );
    }

    /// One well-formed request per route. No test sends these to the
    /// network unless it is marked live.
    const SAMPLES: &[(&str, &str)] = &[
        ("/lookup/{domain}", "/lookup/example.com"),
        ("/whois/{domain}", "/whois/example.com"),
        ("/rdap/domain/{domain}", "/rdap/domain/example.com"),
        ("/rdap/ip/{ip}", "/rdap/ip/1.1.1.1"),
        ("/rdap/asn/{asn}", "/rdap/asn/13335"),
        ("/availability/{domain}", "/availability/example.com"),
        ("/tld/", "/tld/"),
        ("/tld/{tld}", "/tld/com"),
        ("/dns/{domain}/{record_type}", "/dns/example.com/A"),
        ("/ssl/{domain}", "/ssl/example.com"),
        ("/status/{domain}", "/status/example.com"),
        ("/info/{domain}", "/info/example.com"),
        ("/dnssec/{domain}", "/dnssec/example.com"),
        ("/delegation/{domain}", "/delegation/example.com"),
        (
            "/propagation/{domain}/{record_type}",
            "/propagation/example.com/A",
        ),
        ("/dns/trace/{domain}", "/dns/trace/example.com"),
        (
            "/dns/compare/{domain}",
            "/dns/compare/example.com?server_a=8.8.8.8&server_b=1.1.1.1",
        ),
        ("/subdomains/{domain}", "/subdomains/example.com"),
        (
            "/diff/{domain_a}/{domain_b}",
            "/diff/example.com/example.org",
        ),
        ("/caa/{domain}", "/caa/example.com"),
        ("/blocklist/{domain}", "/blocklist/example.com"),
        ("/routing/{domain}", "/routing/example.com"),
        ("/posture/{domain}", "/posture/example.com"),
        ("/headers/{domain}", "/headers/example.com"),
        ("/audit/{domain}", "/audit/example.com"),
        ("/takeover/{domain}", "/takeover/example.com"),
        ("/confusables/{domain}", "/confusables/example.com"),
        ("/abuse/{domain}", "/abuse/example.com"),
        ("/parked/{domain}", "/parked/example.com"),
        ("/stack/{domain}", "/stack/example.com"),
        ("/svcb/{domain}", "/svcb/example.com"),
    ];

    #[test]
    fn every_route_has_a_sample() {
        let mut table: Vec<&str> = routes().iter().map(|r| r.path).collect();
        let mut sampled: Vec<&str> = SAMPLES.iter().map(|(pattern, _)| *pattern).collect();
        table.sort_unstable();
        sampled.sort_unstable();
        assert_eq!(table, sampled);
    }

    #[tokio::test]
    async fn anonymous_callers_get_a_401_on_every_keyed_route() {
        let app = app();
        let keyed: Vec<&str> = routes()
            .iter()
            .filter(|r| r.tier == Tier::Keyed)
            .map(|r| r.path)
            .collect();
        assert!(!keyed.is_empty());
        for (pattern, uri) in SAMPLES {
            if keyed.contains(pattern) {
                let reply = get(&app, uri).await;
                assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{pattern}");
            }
        }
    }

    #[tokio::test]
    async fn every_route_waits_for_a_slot_and_leaves_none_held() {
        // Every slot is taken before any request is sent, so no lookup
        // starts and nothing here touches the network. A 503 from each
        // route proves its lookup runs inside `Call`: bounded, under the
        // deadline, and cancelled with it.
        let server = ServerConfig {
            public: true,
            ..ServerConfig::default()
        };
        let mut settings = Settings::new(&server, Some(KEY.to_string())).unwrap();
        settings.request_timeout = Duration::from_millis(100);
        settings.max_in_flight = 2;
        let mut clients = Clients::from_config(&SeerConfig::default());
        clients.audit_deadline = Duration::from_millis(100);
        let table = routes();
        let state = AppState::new(settings, clients, &table);
        let app = assemble(state.clone(), table);
        let heavy = state.permits.heavy_available();
        let _a = state.permits.acquire(Caller::Keyed, Light).await.unwrap();
        let _b = state.permits.acquire(Caller::Keyed, Light).await.unwrap();
        for (pattern, uri) in SAMPLES {
            let reply = get_with_key(&app, uri, KEY).await;
            assert_eq!(
                reply.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{pattern} did not wait for a slot: {}",
                reply.json
            );
        }
        assert_eq!(state.permits.heavy_available(), heavy);
        assert_eq!(state.permits.available().0, 0);
        assert_eq!(state.per_client.clients(), 0);
    }

    /// The real routes over a recorder, and the recorder.
    fn recorded_app() -> (Router, std::sync::Arc<RecordingCore>) {
        let server = ServerConfig {
            public: true,
            ..ServerConfig::default()
        };
        let settings = Settings::new(&server, Some(KEY.to_string())).unwrap();
        let core = RecordingCore::new();
        let table = routes();
        let state = AppState::with_core(settings, core.clone(), &table);
        (assemble(state, table), core)
    }

    /// What each route asks core for: (route, request, the one call).
    /// Names go to core as the caller spelled them (core normalizes), and
    /// every query parameter that selects the work reaches it.
    const CALLS: &[(&str, &str, &str)] = &[
        (
            "/lookup/{domain}",
            "/lookup/WWW.Example.com",
            "lookup WWW.Example.com",
        ),
        // `info` is the lookup, reshaped.
        ("/info/{domain}", "/info/example.com", "lookup example.com"),
        ("/whois/{domain}", "/whois/example.com", "whois example.com"),
        (
            "/rdap/domain/{domain}",
            "/rdap/domain/example.com",
            "rdap_domain example.com",
        ),
        ("/rdap/ip/{ip}", "/rdap/ip/1.1.1.1", "rdap_ip 1.1.1.1"),
        ("/rdap/asn/{asn}", "/rdap/asn/13335", "rdap_asn 13335"),
        (
            "/availability/{domain}",
            "/availability/example.com",
            "availability example.com",
        ),
        ("/tld/{tld}", "/tld/.COM", "tld_info .COM"),
        (
            "/dns/{domain}/{record_type}",
            "/dns/Example.com/MX",
            "dig Example.com MX @default",
        ),
        (
            "/dns/{domain}/{record_type}",
            "/dns/example.com/TXT?nameserver=9.9.9.9",
            "dig example.com TXT @9.9.9.9",
        ),
        (
            "/ssl/{domain}",
            "/ssl/www.example.com",
            "ssl www.example.com",
        ),
        (
            "/status/{domain}",
            "/status/www.example.com",
            "status www.example.com",
        ),
        (
            "/dnssec/{domain}",
            "/dnssec/example.com",
            "dnssec example.com",
        ),
        (
            "/delegation/{domain}",
            "/delegation/example.com",
            "delegation example.com",
        ),
        (
            "/propagation/{domain}/{record_type}",
            "/propagation/example.com/AAAA",
            "propagation example.com AAAA",
        ),
        // The record type defaults to A on the routes that take it as a
        // query parameter.
        (
            "/dns/trace/{domain}",
            "/dns/trace/Example.com",
            "trace Example.com A",
        ),
        (
            "/dns/trace/{domain}",
            "/dns/trace/example.com?record_type=NS",
            "trace example.com NS",
        ),
        (
            "/dns/compare/{domain}",
            "/dns/compare/example.com?server_a=8.8.8.8&server_b=1.1.1.1&record_type=MX",
            "compare example.com MX @8.8.8.8 @1.1.1.1",
        ),
        (
            "/subdomains/{domain}",
            "/subdomains/example.com",
            "subdomains example.com ct=20s",
        ),
        (
            "/subdomains/{domain}",
            "/subdomains/example.com?resolve=true&concurrency=7",
            "subdomains_resolved example.com x7 ct=20s",
        ),
        (
            "/subdomains/{domain}",
            "/subdomains/example.com?resolve=true",
            "subdomains_resolved example.com x10 ct=20s",
        ),
        (
            "/diff/{domain_a}/{domain_b}",
            "/diff/example.com/example.org",
            "diff example.com example.org",
        ),
        ("/caa/{domain}", "/caa/example.com", "caa example.com"),
        (
            "/blocklist/{domain}",
            "/blocklist/example.com",
            "blocklist example.com",
        ),
        (
            "/routing/{domain}",
            "/routing/example.com",
            "routing example.com",
        ),
        (
            "/posture/{domain}",
            "/posture/example.com",
            "posture example.com",
        ),
        (
            "/headers/{domain}",
            "/headers/example.com",
            "headers example.com",
        ),
        (
            "/audit/{domain}",
            "/audit/example.com",
            "audit example.com only=[] skip=[] no_third_party=false with=[] \
             allow_active=false fail_under=None",
        ),
        // The options reach core; a strange caller never gets active probes.
        (
            "/audit/{domain}",
            "/audit/example.com?only=email,%20tls.cipher&skip=dns,,&third_party=false&format=sarif",
            "audit example.com only=[\"email\", \"tls.cipher\"] skip=[\"dns\"] \
             no_third_party=true with=[] allow_active=false fail_under=None",
        ),
        (
            "/takeover/{domain}",
            "/takeover/example.com?concurrency=3",
            "takeover example.com x3 ct=20s",
        ),
        (
            "/confusables/{domain}",
            "/confusables/example.com?concurrency=50",
            "confusables example.com x50",
        ),
        (
            "/abuse/{domain}",
            "/abuse/WWW.Example.com",
            "abuse WWW.Example.com",
        ),
        (
            "/parked/{domain}",
            "/parked/example.com",
            "parked example.com",
        ),
        ("/stack/{domain}", "/stack/example.com", "stack example.com"),
        (
            "/svcb/{domain}",
            "/svcb/www.example.com",
            "svcb www.example.com",
        ),
    ];

    /// Regression guard for the gap the seam closes: a handler's arguments
    /// to core were covered by live tests only, so one passing the wrong
    /// name, type, server or width would have passed CI.
    #[tokio::test]
    async fn each_route_makes_its_one_core_call_with_the_callers_arguments() {
        let (app, core) = recorded_app();
        for (route, uri, call) in CALLS {
            let reply = get_with_key(&app, uri, KEY).await;
            assert_eq!(core.take(), [*call], "{route}: {uri}");
            // The recorder fails every call with a timeout: the status
            // shows the call's result is what the route answers with.
            assert_eq!(reply.status, StatusCode::GATEWAY_TIMEOUT, "{uri}");
        }
    }

    #[test]
    fn every_route_that_calls_core_is_in_the_call_table() {
        for route in routes() {
            // The TLD list is embedded data: no core call to record.
            let covered = route.path == "/tld/" || CALLS.iter().any(|c| c.0 == route.path);
            assert!(covered, "{} has no row in CALLS", route.path);
        }
    }

    /// The edge checks run before core is asked anything.
    #[tokio::test]
    async fn a_refused_request_never_reaches_core() {
        let (app, core) = recorded_app();
        for uri in [
            "/lookup/a..b",
            "/dns/example.com/NOPE",
            "/ssl/127.0.0.1",
            "/dns/example.com/A?nameserver=10.0.0.1",
            "/takeover/example.com?concurrency=51",
            "/audit/example.com?format=html",
            "/audit/example.com?third_party=maybe",
            "/dns/compare/example.com?server_a=8.8.8.8",
        ] {
            let reply = get_with_key(&app, uri, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
            assert!(core.take().is_empty(), "{uri} reached core");
        }
        // Anonymous on a keyed route, and anonymous choosing a nameserver.
        for uri in [
            "/audit/example.com",
            "/dns/example.com/A?nameserver=9.9.9.9",
        ] {
            assert_eq!(get(&app, uri).await.status, StatusCode::UNAUTHORIZED);
            assert!(core.take().is_empty(), "{uri} reached core");
        }
    }

    /// A cached answer is served without asking core again.
    #[tokio::test]
    async fn a_cache_hit_makes_no_core_call() {
        let (app, core) = recorded_app();
        let first = get(&app, "/tld/").await;
        assert_eq!(first.status, StatusCode::OK);
        assert_eq!(get(&app, "/tld/").await.status, StatusCode::OK);
        assert!(core.take().is_empty());
    }

    #[tokio::test]
    async fn each_cached_route_reads_the_cache_under_its_normalized_key() {
        // Seeds the cache under the key each handler should build, then
        // asks in another spelling. Every slot is held and the deadline is
        // short, so a handler that builds a different key gets a 503
        // instead of the seeded body, and nothing touches the network.
        let server = ServerConfig {
            public: true,
            ..ServerConfig::default()
        };
        let mut settings = Settings::new(&server, Some(KEY.to_string())).unwrap();
        settings.request_timeout = Duration::from_millis(100);
        settings.max_in_flight = 2;
        let table = routes();
        let state = AppState::new(
            settings,
            Clients::from_config(&SeerConfig::default()),
            &table,
        );
        let app = assemble(state.clone(), table);
        let _a = state.permits.acquire(Caller::Keyed, Light).await.unwrap();
        let _b = state.permits.acquire(Caller::Keyed, Light).await.unwrap();
        // (route, key parts, a request that must hit, one that must miss)
        let cases: &[(&str, &[&str], &str, &str)] = &[
            // Registration-level names drop `www.`; per-host ones keep it.
            (
                "/info/{domain}",
                &["example.com"],
                "/info/WWW.Example.com",
                "/info/example.org",
            ),
            (
                "/delegation/{domain}",
                &["example.com"],
                "/delegation/www.example.com",
                "/delegation/example.org",
            ),
            (
                "/posture/{domain}",
                &["example.com"],
                "/posture/www.EXAMPLE.com",
                "/posture/example.org",
            ),
            (
                "/takeover/{domain}",
                &["example.com"],
                "/takeover/www.example.com?concurrency=3",
                "/takeover/example.org",
            ),
            (
                "/confusables/{domain}",
                &["example.com"],
                "/confusables/Example.com?concurrency=50",
                "/confusables/example.org",
            ),
            (
                "/dnssec/{domain}",
                &["www.example.com"],
                "/dnssec/WWW.example.com",
                "/dnssec/example.com",
            ),
            (
                "/caa/{domain}",
                &["www.example.com"],
                "/caa/www.Example.com",
                "/caa/example.com",
            ),
            (
                "/headers/{domain}",
                &["www.example.com"],
                "/headers/www.example.COM",
                "/headers/example.com",
            ),
            (
                "/abuse/{domain}",
                &["www.example.com"],
                "/abuse/WWW.example.com",
                "/abuse/example.com",
            ),
            (
                "/parked/{domain}",
                &["www.example.com"],
                "/parked/www.Example.com",
                "/parked/example.com",
            ),
            (
                "/stack/{domain}",
                &["www.example.com"],
                "/stack/www.example.COM",
                "/stack/example.com",
            ),
            (
                "/svcb/{domain}",
                &["www.example.com"],
                "/svcb/WWW.example.com",
                "/svcb/example.com",
            ),
            (
                "/audit/{domain}",
                &["www.example.com", "json", "third_party", "", ""],
                "/audit/WWW.example.com",
                "/audit/example.com",
            ),
            // Every option selects the answer.
            (
                "/audit/{domain}",
                &["example.com", "sarif", "no_third_party", "email,tls", "dns"],
                "/audit/example.com?format=sarif&third_party=false&only=email,%20tls&skip=dns",
                "/audit/example.com?format=sarif&third_party=false&only=email,tls",
            ),
            (
                "/audit/{domain}",
                &["example.org", "json", "no_third_party", "", ""],
                "/audit/example.org?third_party=false",
                "/audit/example.org",
            ),
            (
                "/audit/{domain}",
                &["example.net", "json", "third_party", "", ""],
                "/audit/example.net?format=json",
                "/audit/example.net?format=junit",
            ),
            // Order matters in a diff.
            (
                "/diff/{domain_a}/{domain_b}",
                &["a.example", "b.example"],
                "/diff/A.example/b.example",
                "/diff/b.example/a.example",
            ),
            // The two shapes of a subdomain answer never share an entry.
            (
                "/subdomains/{domain}",
                &["example.com", "names"],
                "/subdomains/www.example.com",
                "/subdomains/example.com?resolve=true",
            ),
            (
                "/subdomains/{domain}",
                &["example.org", "resolved"],
                "/subdomains/example.org?resolve=true&concurrency=2",
                "/subdomains/example.org?resolve=false",
            ),
            // The record type is part of the answer.
            (
                "/propagation/{domain}/{record_type}",
                &["example.com", "MX"],
                "/propagation/Example.COM/MX",
                "/propagation/example.com/A",
            ),
            (
                "/dns/trace/{domain}",
                &["example.com", "A"],
                "/dns/trace/EXAMPLE.com",
                "/dns/trace/example.com?record_type=MX",
            ),
        ];
        for (index, (route, parts, hit, miss)) in cases.iter().enumerate() {
            let body = format!("{{\"seeded\":{index}}}");
            state
                .cache
                .put(crate::cache::key(route, parts), body.into());
            let reply = get_with_key(&app, hit, KEY).await;
            assert_eq!(reply.status, StatusCode::OK, "{hit} missed its entry");
            assert_eq!(reply.json["seeded"], index, "{hit} read another entry");
            let other = get_with_key(&app, miss, KEY).await;
            assert_eq!(
                other.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{miss} shared {hit}'s entry"
            );
        }
        // A JUnit answer is XML, from the cache as when fresh.
        state.cache.put(
            crate::cache::key(
                "/audit/{domain}",
                &["example.com", "junit", "third_party", "", ""],
            ),
            "<testsuites/>".into(),
        );
        let junit = get_with_key(&app, "/audit/example.com?format=junit", KEY).await;
        assert_eq!(junit.status, StatusCode::OK);
        assert_eq!(junit.headers["content-type"], "application/xml");
        assert_eq!(junit.text, "<testsuites/>");
        // Compare is never cached: nothing is read, whatever is stored.
        let compare = "/dns/compare/example.com?server_a=8.8.8.8&server_b=1.1.1.1";
        state.cache.put(
            crate::cache::key("/dns/compare/{domain}", &["example.com", "A"]),
            "{}".into(),
        );
        assert_eq!(
            get_with_key(&app, compare, KEY).await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn the_keyed_dns_routes_check_their_record_type() {
        for path in [
            "/dns/trace/example.com?record_type=a",
            "/dns/trace/example.com?record_type=ZZZ",
            "/dns/compare/example.com?server_a=8.8.8.8&server_b=1.1.1.1&record_type=A-B",
            "/propagation/example.com/a",
            "/propagation/example.com/ZZZ",
        ] {
            let reply = get_with_key(&app(), path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    async fn compare_refuses_reserved_and_missing_servers() {
        for query in [
            "",
            "?server_a=8.8.8.8",
            "?server_b=8.8.8.8",
            "?server_a=127.0.0.1&server_b=1.1.1.1",
            "?server_a=8.8.8.8&server_b=tls://192.168.1.1",
        ] {
            let path = format!("/dns/compare/example.com{query}");
            let reply = get_with_key(&app(), &path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
        }
        let missing = get_with_key(&app(), "/dns/compare/example.com", KEY).await;
        assert_eq!(missing.json["detail"], "server_a and server_b are required");
        let long = format!(
            "/dns/compare/example.com?server_a={}&server_b=1.1.1.1",
            "a".repeat(513)
        );
        assert_eq!(
            get_with_key(&app(), &long, KEY).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn an_invalid_name_on_a_keyed_route_is_a_400_before_a_slot() {
        for path in [
            "/info/not_a_domain",
            "/dnssec/bad..host",
            "/delegation/-x-.com",
        ] {
            let reply = get_with_key(&app(), path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
        let long = format!("/info/{}", "a".repeat(254));
        assert_eq!(
            get_with_key(&app(), &long, KEY).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn only_the_audit_runs_under_the_audit_deadline() {
        let audit: Vec<&str> = routes()
            .iter()
            .filter(|r| r.deadline == Deadline::Audit)
            .map(|r| r.path)
            .collect();
        assert_eq!(audit, ["/audit/{domain}"]);
    }

    #[test]
    fn the_fan_outs_are_heavy() {
        // These take a slot from the small pool; seer-api limits the same
        // five at its heavy rate.
        let mut heavy: Vec<&str> = routes()
            .iter()
            .filter(|r| r.cost == Heavy)
            .map(|r| r.path)
            .collect();
        heavy.sort_unstable();
        assert_eq!(
            heavy,
            [
                "/audit/{domain}",
                "/confusables/{domain}",
                "/dns/trace/{domain}",
                "/subdomains/{domain}",
                "/takeover/{domain}",
            ]
        );
    }

    #[tokio::test]
    async fn a_concurrency_outside_1_to_50_is_a_400() {
        for route in ["/subdomains", "/takeover", "/confusables"] {
            for value in ["0", "51", "100000", "-1", "ten"] {
                let path = format!("{route}/example.com?concurrency={value}");
                let reply = get_with_key(&app(), &path, KEY).await;
                assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn resolve_must_be_true_or_false() {
        let reply = get_with_key(&app(), "/subdomains/example.com?resolve=maybe", KEY).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reserved_literals_are_refused_on_the_keyed_probes() {
        // The host is a connect target on these routes.
        for path in [
            "/headers/127.0.0.1",
            "/headers/127.0.0.1:443",
            "/audit/10.0.0.1",
            "/diff/169.254.169.254/example.com",
            "/diff/example.com/192.168.1.1",
        ] {
            let reply = get_with_key(&app(), path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    async fn an_invalid_name_on_an_assessment_route_is_a_400_before_a_slot() {
        for path in [
            "/subdomains/not_a_domain",
            "/diff/example.com/bad..host",
            "/caa/bad..host",
            "/posture/-x-.com",
            "/headers/bad..host",
            "/audit/bad..host",
            "/takeover/not_a_domain",
            "/confusables/not_a_domain",
        ] {
            let reply = get_with_key(&app(), path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_every_keyed_route_answers() {
        let app = app();
        let keyed: Vec<&str> = routes()
            .iter()
            .filter(|r| r.tier == Tier::Keyed)
            .map(|r| r.path)
            .collect();
        for (pattern, uri) in SAMPLES {
            if keyed.contains(pattern) {
                let reply = get_with_key(&app, uri, KEY).await;
                assert_eq!(reply.status, StatusCode::OK, "{pattern}: {}", reply.json);
            }
        }
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_a_request_dropped_mid_flight_holds_nothing() {
        // The spec's cancellation test, with real lookups in flight.
        let table = routes();
        let server = ServerConfig {
            public: true,
            ..ServerConfig::default()
        };
        let settings = Settings::new(&server, Some(KEY.to_string())).unwrap();
        let clients = Clients::from_config(&SeerConfig::default());
        let state = AppState::new(settings, clients, &table);
        let app = assemble(state.clone(), table);
        let full = (state.permits.available(), state.permits.heavy_available());
        for (pattern, uri) in SAMPLES {
            let request = tokio::spawn({
                let app = app.clone();
                async move { get_with_key(&app, uri, KEY).await }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            request.abort();
            let _ = request.await;
            assert_eq!(
                (state.permits.available(), state.permits.heavy_available()),
                full,
                "{pattern} left a slot held"
            );
        }
    }

    #[test]
    fn the_whole_table_is_snapshotted() {
        // Path, tier, cost class and deadline of every route: any change to what the
        // server exposes, or how it is limited, shows up in review.
        let table: String = routes()
            .iter()
            .map(|r| {
                let tier = format!("{:?}", r.tier);
                format!(
                    "{:<36} {tier:<7} {:<9} {:?}\n",
                    r.path,
                    r.cost.name(),
                    r.deadline
                )
            })
            .collect();
        insta::assert_snapshot!(table);
    }

    #[test]
    fn paths_are_unique() {
        let mut paths: Vec<&str> = routes().iter().map(|r| r.path).collect();
        let count = paths.len();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), count);
    }

    #[tokio::test]
    async fn the_tld_list_is_served_from_embedded_data() {
        let reply = get(&app(), "/tld/").await;
        assert_eq!(reply.status, StatusCode::OK);
        let tlds = reply.json.as_array().unwrap();
        assert!(tlds.iter().any(|tld| tld == "com"));
    }

    #[tokio::test]
    async fn a_junk_tld_is_a_400() {
        for path in ["/tld/-bad-", "/tld/co.uk", "/tld/a%20b"] {
            let reply = get(&app(), path).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            assert!(reply.json["detail"]
                .as_str()
                .unwrap()
                .starts_with("Invalid TLD"));
        }
    }

    #[tokio::test]
    async fn an_overlong_domain_is_a_400() {
        let path = format!("/lookup/{}", "a".repeat(254));
        let reply = get(&app(), &path).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn undecodable_path_is_a_json_400() {
        let reply = get(&app(), "/lookup/%FF").await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(
            reply.json["detail"].is_string(),
            "must be a JSON detail body"
        );
    }

    #[tokio::test]
    async fn a_bad_record_type_is_a_400_before_any_query() {
        // Lowercase fails the edge token rule; ZZZ passes it and fails
        // core's parser. Neither sends a DNS query.
        for path in [
            "/dns/example.com/a",
            "/dns/example.com/ZZZ",
            "/dns/example.com/A-B",
        ] {
            let reply = get(&app(), path).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    async fn choosing_a_nameserver_needs_the_key() {
        let reply = get(&app(), "/dns/example.com/A?nameserver=8.8.8.8").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            reply.json["detail"],
            "Choosing a nameserver requires an API key"
        );
    }

    #[tokio::test]
    async fn a_reserved_nameserver_is_refused_for_keyed_callers_too() {
        for spec in ["127.0.0.1", "10.0.0.1:53", "tls://192.168.1.1"] {
            let path = format!("/dns/example.com/A?nameserver={spec}");
            let reply = get_with_key(&app(), &path, KEY).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{spec}");
        }
    }

    #[tokio::test]
    async fn an_overlong_nameserver_is_a_400() {
        let path = format!("/dns/example.com/A?nameserver={}", "a".repeat(513));
        let reply = get_with_key(&app(), &path, KEY).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reserved_literals_are_refused_in_any_spelling() {
        // The host is the connect target on these routes. Core refuses the
        // address itself later; this is the clear 400, with no connection.
        for path in [
            "/ssl/127.0.0.1",
            "/ssl/127.0.0.1.",
            "/ssl/127.0.0.1:443",
            "/status/10.0.0.1",
            "/status/169.254.169.254",
            "/rdap/ip/192.168.1.1",
        ] {
            let reply = get(&app(), path).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    async fn an_asn_must_be_a_32_bit_number() {
        for path in ["/rdap/asn/abc", "/rdap/asn/-1", "/rdap/asn/4294967296"] {
            let reply = get(&app(), path).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(
                reply.json["detail"],
                "asn must be a number between 0 and 4294967295"
            );
        }
    }

    #[tokio::test]
    async fn the_tld_list_is_cached_for_browsers_and_proxies() {
        let reply = get(&app(), "/tld/").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers["cache-control"], "max-age=60");
        assert_eq!(reply.headers["content-type"], "application/json");
    }

    #[tokio::test]
    async fn an_invalid_name_is_a_400_before_the_cache_or_a_slot() {
        // Normalization for the cache key rejects these with core's own
        // message; nothing is looked up.
        for path in ["/lookup/not_a_domain", "/ssl/bad..host", "/whois/-x-.com"] {
            let reply = get(&app(), path).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(reply.headers["cache-control"], "no-store", "{path}");
        }
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_every_route_answers_and_repeats_from_the_cache() {
        let app = app();
        for path in [
            "/lookup/example.com",
            "/whois/example.com",
            "/rdap/domain/example.com",
            "/rdap/ip/1.1.1.1",
            "/rdap/asn/13335",
            "/availability/example.com",
            "/tld/",
            "/tld/com",
            "/dns/example.com/A",
            "/ssl/example.com",
            "/status/example.com",
        ] {
            let first = get(&app, path).await;
            assert_eq!(first.status, StatusCode::OK, "{path}: {}", first.json);
            let started = Instant::now();
            let second = get(&app, path).await;
            assert_eq!(second.json, first.json, "{path}");
            assert!(
                started.elapsed() < Duration::from_millis(50),
                "{path} was not served from the cache"
            );
        }
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_lookup_and_dig_answer() {
        let lookup = get(&app(), "/lookup/example.com").await;
        assert_eq!(lookup.status, StatusCode::OK);
        let dig = get(&app(), "/dns/example.com/A").await;
        assert_eq!(dig.status, StatusCode::OK);
        assert_eq!(dig.json["status"], "NOERROR");
    }
}
