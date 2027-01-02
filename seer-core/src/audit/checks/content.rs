//! What the home page loads (`web.content`): scripts from another site
//! with no Subresource Integrity hash, and `http://` resources on the
//! HTTPS page (mixed content). It reads the one GET of `https://<host>/`
//! it shares with `web.headers` (body capped by the fetcher); the markup
//! is scanned with patterns, not parsed, so the check reads only
//! `<script src>`, `<link href>`, `<object data>` and the other embedding
//! tags' `src`, outside HTML comments. Each resource is a subject without
//! its query, so a baseline holds across cache-busting URLs.
//!
//! A failed connection is the `web.headers` check's finding, so here it is
//! not applicable; any other failure is incomplete. A page that is not
//! HTML, or that ended on plain HTTP, has nothing to grade.

use futures::future::BoxFuture;
use reqwest::Url;

use super::{listed, AuditContext, CheckOutput, CheckSpec, HomePage};
use crate::audit::finding::{Category, Finding, Severity};
use crate::http::SendError;
use crate::psl::registrable_domain;

const W: Category = Category::Web;
const CHECK: &str = "web.content";

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(CHECK, W)],
    run,
    third_party: false,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &["web.content.mixed", "web.content.no-sri"];

/// URLs listed in a finding's evidence before the rest are counted.
const MAX_LISTED: usize = 3;

static_regex! {
    /// An opening tag that loads a resource, and its attributes.
    TAG = r#"(?is)<(script|link|img|iframe|audio|video|source|embed|object)\b([^>]*)>"#;
    /// One attribute: name and its (quoted or bare) value.
    ATTR = r#"(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#;
    /// An HTML comment, whose markup the browser never loads.
    COMMENT = r"(?s)<!--.*?-->";
}

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move { output(ctx.domain, ctx.host, ctx.home_page().await) })
}

/// Maps the fetch's outcome to the run. Pure.
fn output(domain: &str, host: &str, fetched: &HomePage) -> CheckOutput {
    let mut out = CheckOutput::default();
    match fetched {
        Ok((head, body)) => {
            let html = head
                .header("content-type")
                .is_some_and(|t| t.to_ascii_lowercase().contains("html"));
            match (Url::parse(&head.final_url), body) {
                (Ok(url), Ok(body)) if html && url.scheme() == "https" => {
                    out.ran(CHECK, W, assess(domain, host, &url, body));
                }
                (Ok(url), Err(e)) if html && url.scheme() == "https" => out.failed(CHECK, W, e),
                _ => out.not_applicable(CHECK, W, "the home page is not an HTML page over HTTPS"),
            }
        }
        Err(SendError::Connect(_)) => out.not_applicable(CHECK, W, "no HTTPS listener"),
        Err(SendError::Other(e)) => out.failed(CHECK, W, e),
    }
    out
}

/// A resource the page loads.
struct Resource {
    tag: String,
    url: String,
    integrity: bool,
    stylesheet: bool,
}

/// Every `src` (or a `<link>`'s `href`, an `<object>`'s `data`) the markup
/// outside comments loads, with whether it carries an `integrity` attribute.
fn resources(body: &str) -> Vec<Resource> {
    let body = COMMENT.replace_all(body, "");
    TAG.captures_iter(&body)
        .filter_map(|tag| {
            let name = tag[1].to_ascii_lowercase();
            let mut url = None;
            let mut integrity = false;
            let mut rel = String::new();
            for attr in ATTR.captures_iter(&tag[2]) {
                let value = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .or_else(|| attr.get(4))
                    .map_or("", |m| m.as_str())
                    .trim();
                match attr[1].to_ascii_lowercase().as_str() {
                    "src" if name != "link" && name != "object" => {
                        url = Some(value.to_string());
                    }
                    "data" if name == "object" => url = Some(value.to_string()),
                    "href" if name == "link" => url = Some(value.to_string()),
                    "integrity" => integrity = !value.is_empty(),
                    "rel" => rel = value.to_ascii_lowercase(),
                    _ => {}
                }
            }
            let stylesheet = rel.split_whitespace().any(|r| r == "stylesheet");
            // A `<link>` that loads nothing (canonical, icon, preconnect…)
            // is not a resource of the page.
            if name == "link" && !stylesheet {
                return None;
            }
            Some(Resource {
                tag: name,
                url: url.filter(|u| !u.is_empty())?,
                integrity,
                stylesheet,
            })
        })
        .collect()
}

/// Mixed content and third-party scripts without SRI. Both Low: browsers
/// block or upgrade most mixed content today, and SRI only helps for files
/// that do not change, but each is a way for someone else to change what
/// the page runs. Pure.
pub(crate) fn assess(domain: &str, host: &str, page: &Url, body: &str) -> Vec<Finding> {
    // First-party is the audited domain's site or the page's: after a
    // redirect to a brand domain, that page's own files are not foreign.
    let site = registrable_domain(domain).unwrap_or(domain);
    let page_host = page.host_str().map(str::to_ascii_lowercase);
    let page_site = page_host
        .as_deref()
        .map(|h| registrable_domain(h).unwrap_or(h));
    let (mut mixed, mut mixed_subjects) = (Vec::new(), Vec::new());
    let (mut unpinned, mut unpinned_subjects) = (Vec::new(), Vec::new());
    // Listed in full; a baseline compares them without the query and
    // fragment, so a cache-busting `?v=123` is not a new resource.
    let add = |list: &mut Vec<String>, subjects: &mut Vec<String>, url: &Url| {
        let text = url.to_string();
        if !list.contains(&text) {
            list.push(text);
        }
        let subject = subject(url);
        if !subjects.contains(&subject) {
            subjects.push(subject);
        }
    };
    for r in resources(body) {
        let Ok(url) = page.join(&r.url) else { continue };
        if url.scheme() == "http" {
            add(&mut mixed, &mut mixed_subjects, &url);
            continue;
        }
        let foreign = url.host_str().is_some_and(|h| {
            let h = h.to_ascii_lowercase();
            let h = registrable_domain(&h).unwrap_or(&h);
            h != site && Some(h) != page_site
        });
        if (r.tag == "script" || r.stylesheet) && foreign && !r.integrity {
            add(&mut unpinned, &mut unpinned_subjects, &url);
        }
    }
    let new = |id, title: &str| Finding::new(id, W, Severity::Low, host, title);
    let mut out = Vec::new();
    if !mixed.is_empty() {
        out.push(
            new(
                "web.content.mixed",
                "HTTPS page loads resources over plain HTTP",
            )
            .evidence(listed(&mixed, MAX_LISTED, ", "))
            .subjects(mixed_subjects)
            .fix("Load every resource over https:// (or add CSP upgrade-insecure-requests)."),
        );
    }
    if !unpinned.is_empty() {
        out.push(
            new(
                "web.content.no-sri",
                "Scripts or stylesheets from another site have no integrity hash",
            )
            .evidence(listed(&unpinned, MAX_LISTED, ", "))
            .subjects(unpinned_subjects)
            .fix("Add integrity=\"sha384-…\" and crossorigin to fixed third-party files, or host them yourself; whoever controls that site controls this page."),
        );
    }
    out
}

/// A resource's URL without its query and fragment.
fn subject(url: &Url) -> String {
    let mut url = url.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::http::ResponseHead;

    fn page() -> Url {
        Url::parse("https://www.example.com/").unwrap()
    }

    fn ids(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.id).collect()
    }

    /// Regression: commented-out markup was reported (browsers load none
    /// of it), and an `<object>`'s `data` was never read.
    #[test]
    fn comments_are_skipped_and_object_data_is_read() {
        let body = r#"<!-- <script src="http://old.example.net/x.js"></script>
            <script src="https://cdn.other.net/old.js"></script> -->
            <object data="http://x.test/a.swf"></object>"#;
        let findings = assess("example.com", "www.example.com", &page(), body);
        assert_eq!(ids(&findings), ["web.content.mixed"]);
        assert_eq!(findings[0].subjects, ["http://x.test/a.swf"]);
    }

    /// Regression: these findings had no subjects, so a baseline accepted
    /// any new mixed or unpinned resource; the subject drops the query.
    #[test]
    fn resources_are_subjects_without_their_query() {
        let one = assess(
            "example.com",
            "www.example.com",
            &page(),
            r#"<script src="https://cdn.other.net/app.js?v=1"></script>"#,
        );
        let two = assess(
            "example.com",
            "www.example.com",
            &page(),
            r#"<script src="https://cdn.other.net/app.js?v=2#x"></script>"#,
        );
        assert_eq!(one[0].subjects, ["https://cdn.other.net/app.js"]);
        assert_eq!(one[0].subjects, two[0].subjects);
    }

    #[test]
    fn a_page_of_own_and_pinned_resources_is_clean() {
        let body = r#"<html><head>
            <link rel="canonical" href="http://www.example.com/">
            <link rel="stylesheet" href="/site.css">
            <script src="https://static.example.com/app.js"></script>
            <script src="https://cdn.other.net/lib.js" integrity="sha384-abc" crossorigin></script>
            <script>inline()</script>
            </head><body><img src="logo.png"></body></html>"#;
        assert!(assess("example.com", "www.example.com", &page(), body).is_empty());
    }

    #[test]
    fn mixed_content_and_unpinned_third_party_scripts_are_low() {
        let body = r#"<SCRIPT SRC='//cdn.other.net/a.js'></SCRIPT>
            <script src=https://cdn.other.net/b.js integrity=""></script>
            <link href="https://fonts.other.net/f.css" rel="preload stylesheet">
            <img src="http://img.example.com/x.png">
            <iframe src="http://widgets.other.net/"></iframe>
            <script src="https://cdn.other.net/c.js"></script>
            <script src="https://cdn.other.net/d.js"></script>"#;
        let f = assess("example.com", "www.example.com", &page(), body);
        assert_eq!(ids(&f), ["web.content.mixed", "web.content.no-sri"]);
        assert!(f.iter().all(|f| f.severity == Severity::Low));
        assert_eq!(
            f[0].evidence.as_deref(),
            Some("http://img.example.com/x.png, http://widgets.other.net/")
        );
        assert_eq!(
            f[1].evidence.as_deref(),
            Some(
                "https://cdn.other.net/a.js, https://cdn.other.net/b.js, \
                 https://fonts.other.net/f.css, +2 more"
            )
        );
        assert!(ids(&f).iter().all(|id| IDS.contains(id)));
    }

    /// Regression: after a redirect to a brand domain, that page's own
    /// script read as "another site" because only the audited domain counted.
    #[test]
    fn the_redirected_page_and_the_audited_domain_are_both_first_party() {
        let page = Url::parse("https://www.example-brand.com/").unwrap();
        let body = r#"<script src="/app.js"></script>
            <script src="https://cdn.example.com/lib.js"></script>
            <script src="https://cdn.other.net/x.js"></script>"#;
        let f = assess("example.com", "example.com", &page, body);
        assert_eq!(ids(&f), ["web.content.no-sri"]);
        assert_eq!(f[0].evidence.as_deref(), Some("https://cdn.other.net/x.js"));
    }

    #[test]
    fn only_an_html_page_over_https_is_graded() {
        let fetched = |url: &str, content_type: &str| {
            Ok((
                ResponseHead {
                    final_url: url.to_string(),
                    status: 200,
                    headers: vec![("content-type".into(), content_type.into())],
                    redirects: 0,
                    own_hsts: None,
                },
                Ok(r#"<img src="http://x.test/a.png">"#.to_string()),
            ))
        };
        let status = |out: CheckOutput| out.runs[0].status.clone();
        let out = output(
            "example.com",
            "example.com",
            &fetched("https://example.com/", "text/html; charset=utf-8"),
        );
        assert_eq!(out.runs[0].status, CheckStatus::Ran);
        assert_eq!(ids(&out.findings), ["web.content.mixed"]);
        for (url, content_type) in [
            ("http://example.com/", "text/html"),
            ("https://example.com/", "application/json"),
        ] {
            assert!(matches!(
                status(output(
                    "example.com",
                    "example.com",
                    &fetched(url, content_type)
                )),
                CheckStatus::NotApplicable { .. }
            ));
        }
    }
}
