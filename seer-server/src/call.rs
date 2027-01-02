//! One request's path through the protection layers.
//!
//! A handler does its edge checks, then hands its lookup to
//! [`Call::respond`], which runs it only if needed and only if allowed:
//! the cache is consulted first, then the client's own share of lookups in
//! flight is checked, then a slot is taken, and the wait for the slot plus
//! the lookup itself share one deadline. (The audit row differs: its wait
//! is bounded the same way, then the audit gets its own, longer deadline
//! from the moment it starts.) Dropping the future at
//! the deadline (or when the client disconnects) cancels the lookup and
//! returns its slots.

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{FromRequestParts, MatchedPath};
use axum::http::header;
use axum::http::request::Parts;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tokio::time::{timeout_at, Instant};

use crate::cache;
use crate::client_ip::ClientAddr;
use crate::error::ApiError;
use crate::state::{AppState, Deadline, RouteMeta};
use crate::tier::Caller;

/// The context of one gated request: the shared state, who is calling, and
/// which route matched.
pub struct Call {
    /// The shared state, for the seer-core calls ([`AppState::core`]).
    pub state: AppState,
    /// Who is calling, as the gate decided.
    pub caller: Caller,
    /// The client an anonymous request is limited as; `None` when keyed.
    client: Option<IpAddr>,
    route: String,
    /// The matched route's row.
    meta: RouteMeta,
    /// When the request reached its handler: the default deadline counts
    /// from here, the wait for a slot included.
    arrived: Instant,
}

impl FromRequestParts<AppState> for Call {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // Both are set for every gated route; their absence means a handler
        // was mounted outside the gate. Fail closed.
        let caller = parts
            .extensions
            .get::<Caller>()
            .copied()
            .ok_or_else(ApiError::internal)?;
        let route = parts
            .extensions
            .get::<MatchedPath>()
            .map(|path| path.as_str().to_string())
            .ok_or_else(ApiError::internal)?;
        // The gate found this row already; missing here means a handler
        // was mounted outside the table. Fail closed.
        let meta = state
            .rows
            .get(route.as_str())
            .copied()
            .ok_or_else(ApiError::internal)?;
        let client = parts.extensions.get::<ClientAddr>().map(|addr| addr.0);
        if caller == Caller::Anonymous && client.is_none() {
            return Err(ApiError::internal());
        }
        Ok(Self {
            state: state.clone(),
            caller,
            client,
            route,
            meta,
            arrived: Instant::now(),
        })
    }
}

impl Call {
    /// When the Certificate Transparency read of `/subdomains` and
    /// `/takeover` must end: two-thirds of the request deadline from the
    /// request's arrival, so a wait for a slot comes out of the CT read's
    /// time too, and `resolve=true` and the takeover scan keep what is left.
    pub fn ct_deadline(&self) -> std::time::Instant {
        (self.arrived + self.state.settings.request_timeout * 2 / 3).into_std()
    }

    /// Answers with the cached response for this route and `parts` (the
    /// normalized values that select the answer), or runs `work` and caches
    /// its success. The answer is JSON.
    pub async fn respond<T, F>(&self, parts: &[&str], work: F) -> Result<Response, ApiError>
    where
        T: Serialize,
        F: Future<Output = seer_core::Result<T>> + Send,
    {
        self.respond_as(parts, JSON, work, to_json).await
    }

    /// [`Call::respond`] for an answer that is not JSON: `encode` turns the
    /// result into the body, sent as `content_type` (fresh or cached, so
    /// `parts` must tell such an answer from a JSON one).
    pub async fn respond_as<T, F, E>(
        &self,
        parts: &[&str],
        content_type: &'static str,
        work: F,
        encode: E,
    ) -> Result<Response, ApiError>
    where
        F: Future<Output = seer_core::Result<T>> + Send,
        E: FnOnce(T) -> Result<Bytes, ApiError>,
    {
        let key = cache::key(&self.route, parts);
        let cache = &self.state.cache;
        if let Some((body, age)) = cache.get(&key) {
            return Ok(answer(
                content_type,
                body,
                cache.cache_control(self.caller, age),
            ));
        }
        let body = self.run(work, encode).await?;
        cache.put(key, body.clone());
        Ok(answer(
            content_type,
            body,
            cache.cache_control(self.caller, Duration::ZERO),
        ))
    }

    /// Runs `work` every time and marks the answer `no-store`. For answers
    /// that must be current, such as a query to a nameserver the caller
    /// chose.
    pub async fn respond_fresh<T, F>(&self, work: F) -> Result<Response, ApiError>
    where
        T: Serialize,
        F: Future<Output = seer_core::Result<T>> + Send,
    {
        let body = self.run(work, to_json).await?;
        Ok(answer(JSON, body, HeaderValue::from_static("no-store")))
    }

    /// Takes a slot, runs `work` and encodes its result, all within the
    /// row's deadline.
    async fn run<T, F, E>(&self, work: F, encode: E) -> Result<Bytes, ApiError>
    where
        F: Future<Output = seer_core::Result<T>> + Send,
        E: FnOnce(T) -> Result<Bytes, ApiError>,
    {
        // One client may have only so many lookups running. This is checked
        // first and never waits, so a client over its share costs nothing.
        let _client_slot = match self.client {
            Some(client) => Some(
                self.state
                    .per_client
                    .enter(client)
                    .ok_or_else(|| ApiError::rate_limited(Duration::from_secs(1)))?,
            ),
            None => None,
        };
        // The wait for a slot is bounded the same way on every route. No
        // slot in time: nothing was started, so the caller may retry.
        let slot_by = self.arrived + self.state.settings.request_timeout;
        let _held = timeout_at(
            slot_by,
            self.state.permits.acquire(self.caller, self.meta.cost),
        )
        .await
        .map_err(|_| ApiError::busy())?
        .map_err(|_| ApiError::internal())?;
        let deadline = match self.meta.deadline {
            // One budget for the wait and the lookup.
            Deadline::Default => slot_by,
            // An audit returns a useful report at its own timeout, so its
            // budget starts once it runs: time spent queued must not turn
            // that report into a 504.
            Deadline::Audit => Instant::now() + self.state.core.audit_deadline(),
        };
        let value = timeout_at(deadline, work)
            .await
            .map_err(|_| ApiError::timeout())??;
        encode(value)
    }
}

const JSON: &str = "application/json";

/// A result as a JSON body.
fn to_json<T: Serialize>(value: T) -> Result<Bytes, ApiError> {
    serde_json::to_vec(&value)
        .map(Bytes::from)
        .map_err(|_| ApiError::internal())
}

/// A success of `content_type` with the given `Cache-Control`.
fn answer(content_type: &'static str, body: Bytes, cache_control: HeaderValue) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CACHE_CONTROL, cache_control),
        ],
        body,
    )
        .into_response()
}
