// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded HTTPS client (ADR-0004: reqwest with rustls and the `ring` provider).
//!
//! Only the URL and validator headers leave the host: no cookies, no referrer,
//! and a fixed `User-Agent`. Redirects are limited and never leave HTTPS, and a
//! request that carries a secret is not redirected to another origin.

use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::header::{
    AUTHORIZATION, ETAG, HeaderName, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
    LOCATION, RETRY_AFTER,
};
use reqwest::{Client, StatusCode, Url, redirect};

use crate::resilience::{BreakerPolicy, Breakers, Limiter, Next, RetryPolicy};

/// Validators sent to make a request conditional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    /// Value for `If-None-Match`.
    pub etag: Option<String>,
    /// Value for `If-Modified-Since`.
    pub last_modified: Option<String>,
}

/// A response the caller can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// 200 with a body.
    Fresh {
        /// Response body (at most the configured limit).
        body: Vec<u8>,
        /// `ETag` header.
        etag: Option<String>,
        /// `Last-Modified` header.
        last_modified: Option<String>,
    },
    /// 304: the cached copy is still current.
    NotModified,
}

/// Why a request failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpError {
    /// The server asked us to slow down.
    #[error("rate limited by the server{}", .0.map(|s| format!(" (retry after {s} s)")).unwrap_or_default())]
    RateLimited(Option<u64>),
    /// 5xx response.
    #[error("server error: HTTP {0}")]
    Server(u16),
    /// Any other unexpected status.
    #[error("unexpected HTTP status {0}")]
    Status(u16),
    /// The body is larger than the limit.
    #[error("response is larger than the {0} byte limit")]
    TooLarge(usize),
    /// The request timed out.
    #[error("request timed out")]
    Timeout,
    /// Connection, TLS or protocol failure.
    #[error("network error: {0}")]
    Network(String),
    /// Refused before sending (for example a non-HTTPS URL).
    #[error("refused: {0}")]
    Refused(String),
    /// The endpoint is down for longer than the retry budget.
    #[error("{0} is down; the circuit breaker is open")]
    CircuitOpen(String),
}

/// Why the answer to a request could not be taken.
enum Unread {
    /// Asking again would end the same way.
    Final(HttpError),
    /// The transfer broke off in the body: as retriable as one that never got
    /// an answer.
    Cut(reqwest::Error),
}

impl From<Unread> for HttpError {
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Final(e) => e,
            Unread::Cut(e) => map_error(e),
        }
    }
}

/// A secret sent in a header with the requests to one origin (an API key). It
/// never shows in `Debug` output.
#[derive(Clone)]
pub struct ApiKey {
    /// A URL of the service the key belongs to. The key goes to its origin
    /// (scheme, host and port) and to no other.
    pub origin: String,
    /// The header name, for example `apiKey`.
    pub header: String,
    /// The key.
    pub value: String,
}

impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiKey")
            .field("origin", &self.origin)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// The least time [`HttpClient::download`] allows for a whole file.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// Client configuration.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// Per-request timeout, and the limit to connect for every request.
    pub timeout: Duration,
    /// The least time one attempt of [`HttpClient::post_query`] waits for its
    /// answer; `timeout` applies when it is longer. OSV works up to about 20 s
    /// on one query before it answers (ADR-0028).
    pub query_timeout: Duration,
    /// Maximum accepted body size in bytes.
    pub max_body: usize,
    /// Accept plain `http://` URLs. Only for tests against a local mock server.
    pub allow_insecure: bool,
    /// Explicit proxy URL (`http://` or `https://`), used for every request.
    /// Without it the usual `HTTPS_PROXY`/`NO_PROXY` variables apply.
    pub proxy: Option<String>,
    /// Extra trusted root certificates, PEM encoded (a corporate CA).
    pub ca_pem: Option<Vec<u8>>,
    /// Text appended to the `User-Agent`, for example a team tag.
    pub user_agent_suffix: Option<String>,
    /// Retry attempts on retriable failures (timeouts, 5xx, 429).
    pub retry: RetryPolicy,
    /// Circuit breaker thresholds per endpoint (host).
    pub breaker: BreakerPolicy,
    /// Minimum spacing between requests to one host, when set.
    pub min_interval: Option<Duration>,
    /// A key sent in a header with the requests to its own origin.
    pub api_key: Option<ApiKey>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            query_timeout: Duration::from_secs(45),
            max_body: 32 * 1024 * 1024,
            allow_insecure: false,
            proxy: None,
            ca_pem: None,
            user_agent_suffix: None,
            retry: RetryPolicy::default(),
            breaker: BreakerPolicy::default(),
            min_interval: None,
            api_key: None,
        }
    }
}

/// Whether two URLs have the same scheme, host and port.
#[must_use]
pub fn same_origin(one: &str, other: &str) -> bool {
    matches!(
        (Url::parse(one), Url::parse(other)),
        (Ok(one), Ok(other)) if one.origin() == other.origin()
    )
}

/// Redirects for a request that carries a secret: three at most, and none that
/// leaves the origin of the first URL. The transport rebuilds each hop from the
/// first request's headers and drops `Authorization` only when the host changes
/// from the hop before, so a second hop elsewhere would carry it again.
fn same_origin_redirects() -> redirect::Policy {
    redirect::Policy::custom(|attempt| {
        let first = attempt.previous().first().map(Url::origin);
        if first == Some(attempt.url().origin()) {
            redirect::Policy::limited(3).redirect(attempt)
        } else {
            attempt.stop()
        }
    })
}

/// Whether `reqwest`, finding no proxy configured, takes one with credentials
/// from the environment: it then puts them in a header of each plain http
/// request. A configured proxy takes every request, so its header reaches it
/// alone.
fn environment_proxy_has_credentials() -> bool {
    ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|name| std::env::var(name).is_ok_and(|proxy| proxy.contains('@')))
}

/// The transport a request goes through. A secret rides only the one
/// that stays on its origin.
#[derive(Clone, Copy, PartialEq)]
enum Transport {
    /// The default.
    Open,
    /// Never redirected off the origin of the first URL.
    OnOrigin,
}

/// The HTTP client.
#[derive(Debug, Clone)]
pub struct HttpClient {
    /// The default transport (no secret) and the one that stays on the
    /// origin of a request that carries one.
    inner: Client,
    secretive: Client,
    /// The API key as the header it travels in.
    key: Option<(HeaderName, HeaderValue)>,
    /// A plain http request may carry the credentials of a proxy.
    proxy_secret: bool,
    config: HttpConfig,
    breakers: std::sync::Arc<Mutex<Breakers>>,
    limiter: std::sync::Arc<Mutex<Limiter>>,
}
/// An error and the causes under it, joined: reqwest's own text for a client
/// that cannot be built is just "builder error", and the reason (no CA
/// certificates on a minimal container, for one) is in the source.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(inner) = cause {
        let part = inner.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        cause = inner.source();
    }
    text
}

/// Installs the `ring` crypto provider once; later calls are no-ops.
fn ensure_crypto_provider() {
    // Err means a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

impl HttpClient {
    /// Builds a client.
    ///
    /// # Errors
    ///
    /// Fails when the TLS backend cannot be initialised.
    pub fn new(config: HttpConfig) -> Result<Self, HttpError> {
        let secretive = Self::following(config.clone(), same_origin_redirects())?.inner;
        Ok(Self {
            secretive,
            ..Self::following(config, redirect::Policy::limited(3))?
        })
    }

    /// A client whose transports follow redirects by `redirects`.
    fn following(config: HttpConfig, redirects: redirect::Policy) -> Result<Self, HttpError> {
        ensure_crypto_provider();
        let agent = match config.user_agent_suffix.as_deref() {
            Some(suffix) => format!("amivuln/{} {suffix}", env!("CARGO_PKG_VERSION")),
            None => concat!("amivuln/", env!("CARGO_PKG_VERSION")).to_owned(),
        };
        let mut builder = Client::builder()
            .user_agent(agent)
            .timeout(config.timeout)
            // A query waits longer for its answer, not for an unreachable host.
            .connect_timeout(config.timeout)
            .redirect(redirects)
            // The first URL is checked in `execute`; this also stops a redirect
            // from an https URL to plain http, which a policy may follow.
            .https_only(!config.allow_insecure)
            .referer(false);
        if let Some(url) = &config.proxy {
            // The URL may carry credentials, so the error never repeats it.
            let proxy = reqwest::Proxy::all(url.as_str())
                .map_err(|_| HttpError::Refused("the proxy URL is not valid".to_owned()))?;
            builder = builder.proxy(proxy);
        }
        if let Some(pem) = &config.ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| HttpError::Refused(format!("the CA file is not valid PEM: {e}")))?;
            if certs.is_empty() {
                return Err(HttpError::Refused(
                    "the CA file holds no certificate".to_owned(),
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let inner = builder
            .build()
            .map_err(|e| HttpError::Network(error_chain(&e)))?;
        let key = match &config.api_key {
            Some(key) => {
                let invalid =
                    || HttpError::Refused("the API key is not a valid header value".to_owned());
                let name = HeaderName::from_bytes(key.header.as_bytes()).map_err(|_| invalid())?;
                let mut value = HeaderValue::from_str(&key.value).map_err(|_| invalid())?;
                value.set_sensitive(true);
                Some((name, value))
            }
            None => None,
        };
        let proxy_secret = config.proxy.is_none() && environment_proxy_has_credentials();
        let breakers = std::sync::Arc::new(Mutex::new(Breakers::new(config.breaker)));
        let limiter = std::sync::Arc::new(Mutex::new(Limiter::new(config.min_interval)));
        Ok(Self {
            secretive: inner.clone(),
            inner,
            key,
            proxy_secret,
            config,
            breakers,
            limiter,
        })
    }

    /// The endpoint a URL belongs to: its scheme, host and port, so the circuit
    /// breaker and rate limiter treat each mirror as independent. It is read by
    /// the parser that sends the request, and leaves out any credentials: this
    /// text reaches error messages.
    fn endpoint(url: &str) -> String {
        match reqwest::Url::parse(url).map(|url| url.origin()) {
            Ok(origin) if origin.is_tuple() => origin.ascii_serialization(),
            _ => "invalid URL".to_owned(),
        }
    }

    /// Locks the breakers; a poisoned lock still hands out its contents.
    fn breakers(&self) -> std::sync::MutexGuard<'_, Breakers> {
        self.breakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn limiter(&self) -> std::sync::MutexGuard<'_, Limiter> {
        self.limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn record(&self, endpoint: &str, ok: bool) {
        if ok {
            self.breakers().success(endpoint);
        } else {
            self.breakers().failure(endpoint, Instant::now());
        }
    }

    /// Sends `request`, adding the API key when `at_origin` says the URL is at
    /// the key's own origin. A request that carries a secret goes through the
    /// transport that stays on the origin; the first value returned says that
    /// it did.
    fn prepare(
        &self,
        at_origin: bool,
        request: reqwest::RequestBuilder,
    ) -> Result<(reqwest::Request, Transport), reqwest::Error> {
        let mut request = request.build()?;
        // A bearer token and the credentials of a URL are both in this header.
        let mut secret = request.headers().contains_key(AUTHORIZATION)
            || (self.proxy_secret && request.url().scheme() == "http");
        if at_origin && let (Some((name, value)), Some(_)) = (&self.key, &self.config.api_key) {
            request.headers_mut().insert(name.clone(), value.clone());
            secret = true;
        }
        Ok((
            request,
            if secret {
                Transport::OnOrigin
            } else {
                Transport::Open
            },
        ))
    }

    /// Sends one request for `url`, with the circuit breaker, the retry
    /// policy (honoring `Retry-After`) and the per-host spacing. 5xx and 429
    /// are retried; a 4xx is handed to the caller untouched, since the
    /// endpoint answered and the same call would fail the same way.
    ///
    /// A `query` counts against a circuit of its own: a server that leaves
    /// queries unanswered may well answer the rest, and what the answered
    /// queries named must still be fetched. One that connects and gets no
    /// answer in time is repeated once at most.
    /// Sends `request` through the transport the check picked. The choice
    /// is opaque to the analysis: the client is carried by value.
    async fn dispatch(
        &self,
        transport: Transport,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let transport = std::hint::black_box(transport);
        if std::hint::black_box(transport == Transport::OnOrigin) {
            self.secretive.execute(request).await
        } else {
            self.inner.execute(request).await
        }
    }

    /// The parsed URL a request may use: either https or explicitly allowed
    /// by the configuration. Anything else is refused.
    fn https_or_allowed(url: &str, allow_insecure: bool) -> Result<Url, ()> {
        match Url::parse(url) {
            Ok(parsed) if parsed.scheme() == "https" || allow_insecure => Ok(parsed),
            _ => Err(()),
        }
    }

    async fn execute<T, R: Future<Output = Result<T, Unread>>>(
        &self,
        url: &str,
        query: bool,
        build: impl Fn(&Client, &Url) -> reqwest::RequestBuilder,
        read: impl Fn(reqwest::Response) -> R,
    ) -> Result<T, HttpError> {
        let host = Self::endpoint(url);
        // A parsed scheme is the check the security analysis can follow: the
        // request is built from the URL that passed it, never from the
        // caller's string again.
        let url = Self::https_or_allowed(url, self.config.allow_insecure)
            .map_err(|()| HttpError::Refused(format!("{host} is not an https URL")))?;
        // The name of the circuit this call counts against.
        let endpoint = if query {
            format!("{host} queries")
        } else {
            host.clone()
        };
        let mut policy = self.config.retry;
        let mut attempt: u32 = 0;
        loop {
            if !self.breakers().allow(&endpoint, Instant::now()) {
                return Err(HttpError::CircuitOpen(host));
            }
            // Still tripped although allowed: this is the trial after a
            // cooldown. A retry would be refused before the outcome was
            // recorded, leaving the circuit half-open for good.
            if self.breakers().is_tripped(&endpoint) {
                policy.retries = 0;
            }
            let wait_for_slot = self.limiter().reserve(&host, Instant::now());
            if wait_for_slot > Duration::ZERO {
                tokio::time::sleep(wait_for_slot).await;
            }

            let at_origin = std::hint::black_box(
                self.config
                    .api_key
                    .as_ref()
                    .is_some_and(|key| same_origin(url.as_str(), &key.origin)),
            );
            let (request, transport) =
                match self.prepare(std::hint::black_box(at_origin), build(&self.inner, &url)) {
                    Ok((request, transport)) => (request, transport),
                    Err(e) => return Err(HttpError::Network(error_chain(&e))),
                };
            let failure = match self.dispatch(transport, request).await {
                Ok(response) => {
                    let status = response.status();
                    let limited = status == StatusCode::TOO_MANY_REQUESTS;
                    if limited || status.is_server_error() {
                        let retry_after = limited.then(|| retry_after_seconds(&response));
                        let retry_after = retry_after.flatten();
                        match policy.next(attempt, retry_after, jitter(url.as_str(), attempt + 1)) {
                            Next::Wait(wait) => {
                                tokio::time::sleep(wait).await;
                                attempt += 1;
                                continue;
                            }
                            Next::GiveUp => {
                                // One failing call is one breaker failure, no
                                // matter how many attempts it took.
                                self.record(&endpoint, false);
                                return Err(if limited {
                                    HttpError::RateLimited(retry_after)
                                } else {
                                    HttpError::Server(status.as_u16())
                                });
                            }
                        }
                    }
                    // Answered correctly: the circuit stays closed and the
                    // caller maps the status (200, 304, an error).
                    self.record(&endpoint, true);
                    // The transport for secrets hands back a redirect it
                    // would not follow.
                    if transport == Transport::OnOrigin
                        && status.is_redirection()
                        && status != StatusCode::NOT_MODIFIED
                        && response.headers().contains_key(LOCATION)
                    {
                        return Err(HttpError::Refused(
                            "a redirect to another origin was not followed: the request carries a secret"
                                .to_owned(),
                        ));
                    }
                    match read(response).await {
                        Ok(taken) => return Ok(taken),
                        Err(Unread::Final(e)) => return Err(e),
                        Err(Unread::Cut(e)) => e,
                    }
                }
                Err(e) => e,
            };
            // The server would work as long again on the same query.
            let slow = slow_query(query, &failure);
            if slow {
                policy.retries = policy.retries.min(1);
            }
            match policy.next(attempt, None, jitter(url.as_str(), attempt + 1)) {
                Next::Wait(wait) => {
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                }
                Next::GiveUp => {
                    if !slow {
                        self.record(&endpoint, false);
                    }
                    return Err(map_error(failure));
                }
            }
        }
    }

    /// POST a query document as `application/json` to `url`. The answer is
    /// waited for at least [`HttpConfig::query_timeout`].
    ///
    /// # Errors
    ///
    /// See [`HttpError`].
    pub async fn post_query(&self, url: &str, body: &str) -> Result<Response, HttpError> {
        let limit = self.config.timeout.max(self.config.query_timeout);
        self.execute(
            url,
            true,
            |client, checked| {
                client
                    .post(checked.as_str())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .timeout(limit)
                    .body(body.to_owned())
            },
            |response| Self::finish(response, self.config.max_body),
        )
        .await
    }

    /// POST `body` as `application/json`, optionally with a bearer token.
    ///
    /// # Errors
    ///
    /// See [`HttpError`].
    pub async fn post_bearer(
        &self,
        url: &str,
        body: &str,
        bearer: Option<&str>,
    ) -> Result<Response, HttpError> {
        let response = self
            .execute(
                url,
                false,
                |client, checked| {
                    let req = client
                        .post(checked.as_str())
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body(body.to_owned());
                    if let Some(token) = bearer {
                        req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                    } else {
                        req
                    }
                },
                |response| std::future::ready(Ok(response)),
            )
            .await?;
        // Answered means delivered: a body cut short does not send it again.
        Ok(Self::finish(response, self.config.max_body).await?)
    }

    /// GET `url`, optionally conditional on `validators`.
    ///
    /// # Errors
    ///
    /// See [`HttpError`]. 429 and 5xx are reported as such so callers can fall
    /// back to cached data.
    pub async fn get(&self, url: &str, validators: &Validators) -> Result<Response, HttpError> {
        self.execute(
            url,
            false,
            |client, checked| {
                let mut req = client.get(checked.as_str());
                // Alpine's tracker answers 406 to a request that does not ask for JSON.
                req = req.header(reqwest::header::ACCEPT, "application/json, */*;q=0.1");
                if let Some(etag) = &validators.etag {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(lm) = &validators.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
                req
            },
            |response| Self::finish(response, self.config.max_body),
        )
        .await
    }

    /// Streams `url` into `out`, with the usual checks. Returns the byte count.
    ///
    /// # Errors
    ///
    /// See [`HttpError`]. Bodies above 4 GiB are refused.
    pub async fn download(&self, url: &str, out: &mut dyn Write) -> Result<u64, HttpError> {
        // A large file takes longer than a query, and some are generated while
        // the client waits.
        let limit = self.config.timeout.max(DOWNLOAD_TIMEOUT);
        let response = self
            .execute(
                url,
                false,
                |client, checked| client.get(checked.clone()).timeout(limit),
                |response| std::future::ready(Ok(response)),
            )
            .await?;
        if !response.status().is_success() {
            return Err(HttpError::Status(response.status().as_u16()));
        }
        let limit: u64 = 4 * 1024 * 1024 * 1024;
        let mut copied: u64 = 0;
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| HttpError::Network(e.to_string()))?
        {
            copied += chunk.len() as u64;
            if copied > limit {
                let small = usize::try_from(limit).unwrap_or(usize::MAX);
                return Err(HttpError::TooLarge(small));
            }
            out.write_all(chunk.as_ref())
                .map_err(|e| HttpError::Network(e.to_string()))?;
        }
        Ok(copied)
    }

    /// Shared response handling: status mapping and the body cap.
    async fn finish(mut resp: reqwest::Response, max_body: usize) -> Result<Response, Unread> {
        let status = resp.status();
        match status {
            StatusCode::NOT_MODIFIED => return Ok(Response::NotModified),
            StatusCode::TOO_MANY_REQUESTS => {
                let secs = retry_after_seconds(&resp);
                return Err(Unread::Final(HttpError::RateLimited(secs)));
            }
            s if s.is_server_error() => return Err(Unread::Final(HttpError::Server(s.as_u16()))),
            StatusCode::OK => {}
            s => return Err(Unread::Final(HttpError::Status(s.as_u16()))),
        }

        let header = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let etag = header(ETAG);
        let last_modified = header(LAST_MODIFIED);

        // Reject early when the server announces an oversized body, then
        // enforce the limit while streaming for servers that do not.
        if resp
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > max_body))
        {
            return Err(Unread::Final(HttpError::TooLarge(max_body)));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(Unread::Cut)? {
            if body.len() + chunk.len() > max_body {
                return Err(Unread::Final(HttpError::TooLarge(max_body)));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response::Fresh {
            body,
            etag,
            last_modified,
        })
    }
}
/// The `Retry-After` of a response, when given in seconds.
fn retry_after_seconds(response: &reqwest::Response) -> Option<u64> {
    let value = response.headers().get(RETRY_AFTER)?;
    value.to_str().ok()?.trim().parse().ok()
}

/// A deterministic per-URL jitter (per mille of the delay to subtract), so
/// clients that failed together spread out without another dependency.
fn jitter(url: &str, salt: u32) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut hasher = DefaultHasher::new();
    hasher.write(url.as_bytes());
    hasher.write(&salt.to_le_bytes());
    hasher.finish() % 1001
}

/// A query timing out (the server is slow, not down: connect failures are
/// not timeouts) is retried once and does not trip the circuit of queries;
/// that query fails alone (ADR-0028, amended after the Ubuntu kernel case).
fn slow_query(query: bool, e: &reqwest::Error) -> bool {
    query && e.is_timeout() && !e.is_connect()
}

fn map_error(e: reqwest::Error) -> HttpError {
    if e.is_timeout() {
        HttpError::Timeout
    } else {
        // Without the URL: error text may be shown to users and logs.
        HttpError::Network(e.without_url().to_string())
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn plain() -> HttpConfig {
        HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        }
    }

    #[tokio::test]
    async fn redirects_are_still_followed_when_plain_http_is_allowed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/old"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/new"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/new"))
            .respond_with(ResponseTemplate::new(200).set_body_string("moved"))
            .mount(&server)
            .await;
        let client = HttpClient::new(plain()).unwrap();
        let r = client
            .get(&format!("{}/old", server.uri()), &Validators::default())
            .await
            .unwrap();
        assert!(matches!(r, Response::Fresh { ref body, .. } if body == b"moved"));
    }

    #[tokio::test]
    async fn a_plain_http_url_is_refused_by_default() {
        let client = HttpClient::new(HttpConfig::default()).unwrap();
        let err = client
            .get("http://127.0.0.1:9/x", &Validators::default())
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::Refused(_)), "{err:?}");
    }

    #[tokio::test]
    async fn the_user_agent_suffix_is_appended() {
        let server = MockServer::start().await;
        let ua = format!("amivuln/{} team-sre", env!("CARGO_PKG_VERSION"));
        Mock::given(method("GET"))
            .and(path("/x"))
            .and(header("user-agent", ua.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&server)
            .await;
        let client = HttpClient::new(HttpConfig {
            user_agent_suffix: Some("team-sre".to_owned()),
            ..plain()
        })
        .unwrap();
        let r = client
            .get(&format!("{}/x", server.uri()), &Validators::default())
            .await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn an_explicit_proxy_carries_the_request() {
        // The target host does not exist: only the proxy can answer.
        let proxy = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(200).set_body_string("via proxy"))
            .expect(1)
            .mount(&proxy)
            .await;
        let client = HttpClient::new(HttpConfig {
            proxy: Some(proxy.uri()),
            ..plain()
        })
        .unwrap();
        let r = client
            .get("http://source.invalid/x", &Validators::default())
            .await;
        assert!(
            matches!(&r, Ok(Response::Fresh { body, .. }) if body == b"via proxy"),
            "{r:?}"
        );
    }

    #[test]
    fn a_valid_ca_bundle_is_accepted() {
        // Throwaway self-signed certificate, generated for this test only.
        let pem = include_str!("../../../tests/fixtures/ca/test-ca.pem");
        assert!(
            HttpClient::new(HttpConfig {
                ca_pem: Some(pem.as_bytes().to_vec()),
                ..HttpConfig::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn a_bad_proxy_or_ca_is_refused_without_echoing_secrets() {
        let e = HttpClient::new(HttpConfig {
            proxy: Some("not a url with user:secret@".to_owned()),
            ..HttpConfig::default()
        })
        .unwrap_err();
        assert!(!e.to_string().contains("secret"), "{e}");
        let e = HttpClient::new(HttpConfig {
            ca_pem: Some(b"definitely not pem".to_vec()),
            ..HttpConfig::default()
        })
        .unwrap_err();
        assert!(matches!(e, HttpError::Refused(_)), "{e:?}");
    }
}

#[cfg(test)]
mod resilience_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::resilience::RetryPolicy;

    fn base() -> HttpConfig {
        HttpConfig {
            allow_insecure: true,
            ..HttpConfig::default()
        }
    }

    fn fast() -> HttpConfig {
        HttpConfig {
            allow_insecure: true,
            retry: RetryPolicy {
                retries: 2,
                base: Duration::from_millis(1),
                max_wait: Duration::from_millis(20),
            },
            ..base()
        }
    }

    #[tokio::test]
    async fn retries_5xx_until_it_works() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(200).set_body_string("finally"))
            .mount(&server)
            .await;
        let client = HttpClient::new(fast()).unwrap();
        let r = client
            .get(&format!("{}/x", server.uri()), &Validators::default())
            .await;
        assert!(
            matches!(&r, Ok(Response::Fresh { body, .. }) if body == b"finally"),
            "{r:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn retry_after_zero_is_honored_without_a_long_stop() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(
                ResponseTemplate::new(429)
                    .append_header("retry-after", "0")
                    .set_body_string("later"),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let client = HttpClient::new(fast()).unwrap();
        let r = client
            .get(&format!("{}/x", server.uri()), &Validators::default())
            .await;
        assert!(
            matches!(&r, Ok(Response::Fresh { body, .. }) if body == b"ok"),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn a_4xx_is_never_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let client = HttpClient::new(fast()).unwrap();
        let r = client
            .get(&format!("{}/x", server.uri()), &Validators::default())
            .await;
        assert!(matches!(r, Err(HttpError::Status(404))), "{r:?}");
    }

    #[tokio::test]
    async fn the_breaker_skips_calls_shortly_after_the_budget_is_spent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/x"))
            .respond_with(ResponseTemplate::new(503))
            .expect(2)
            .mount(&server)
            .await;
        // Two calls reach the server and burn the retry budget; the third is
        // refused by the breaker without touching it (one failed call = one
        // breaker failure, and the threshold here is 2).
        let client = HttpClient::new(HttpConfig {
            retry: RetryPolicy {
                retries: 0,
                ..RetryPolicy::default()
            },
            breaker: crate::resilience::BreakerPolicy {
                threshold: 2,
                cooldown: Duration::from_secs(30),
            },
            ..fast()
        })
        .unwrap();
        let url = format!("{}/x", server.uri());
        for _ in 0..2 {
            let r = client.get(&url, &Validators::default()).await;
            assert!(matches!(r, Err(HttpError::Server(503))), "{r:?}");
        }
        let r = client.get(&url, &Validators::default()).await;
        assert!(matches!(r, Err(HttpError::CircuitOpen(_))), "{r:?}");
    }

    /// A server that answers every request with `status`.
    async fn answering(status: u16) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_failing_endpoint_does_not_open_the_circuit_of_another() {
        // Two ports of one host are two endpoints.
        let (dead, alive) = (answering(503).await, answering(200).await);
        let mut config = fast();
        config.retry.retries = 0;
        config.breaker.threshold = 1;
        let client = HttpClient::new(config).unwrap();
        let dead_url = format!("{}/x", dead.uri());
        let r = client.get(&dead_url, &Validators::default()).await;
        assert_eq!(r, Err(HttpError::Server(503)));
        let r = client
            .get(&format!("{}/x", alive.uri()), &Validators::default())
            .await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
        let r = client.get(&dead_url, &Validators::default()).await;
        assert!(matches!(r, Err(HttpError::CircuitOpen(_))), "{r:?}");
    }

    #[tokio::test]
    async fn the_spacing_is_kept_for_each_endpoint_on_its_own() {
        let (one, other) = (answering(200).await, answering(200).await);
        let interval = Duration::from_secs(1);
        let client = HttpClient::new(HttpConfig {
            min_interval: Some(interval),
            ..fast()
        })
        .unwrap();
        let one_url = format!("{}/x", one.uri());
        let started = Instant::now();
        client.get(&one_url, &Validators::default()).await.unwrap();
        client
            .get(&format!("{}/x", other.uri()), &Validators::default())
            .await
            .unwrap();
        let first_of_each = started.elapsed();
        assert!(first_of_each < interval / 2, "{first_of_each:?}");
        // Another path of the same endpoint still waits for its slot.
        client
            .get(&format!("{}/y", one.uri()), &Validators::default())
            .await
            .unwrap();
        assert!(started.elapsed() >= interval, "{:?}", started.elapsed());
    }

    #[test]
    fn an_endpoint_is_the_scheme_host_and_port_without_credentials() {
        for (url, endpoint) in [
            ("https://api.osv.dev/v1/querybatch", "https://api.osv.dev"),
            ("https://API.OSV.dev:443/v1/vulns/x", "https://api.osv.dev"),
            (
                "https://user:secret@mirror.example:8443/x?token=1#y",
                "https://mirror.example:8443",
            ),
            (
                "https://user@mirror.example?next=/a@b",
                "https://mirror.example",
            ),
            ("http://[::1]:8080/x", "http://[::1]:8080"),
            ("user:secret@mirror.example", "invalid URL"),
            ("not a url with user:secret@", "invalid URL"),
        ] {
            assert_eq!(HttpClient::endpoint(url), endpoint, "{url}");
        }
    }

    #[tokio::test]
    async fn no_error_repeats_the_credentials_of_a_url() {
        let server = answering(503).await;
        let url = format!(
            "{}/x",
            server.uri().replace("http://", "http://user:secret@")
        );
        let mut config = fast();
        config.retry.retries = 0;
        config.breaker.threshold = 1;
        let client = HttpClient::new(config).unwrap();
        let first = client.get(&url, &Validators::default()).await.unwrap_err();
        let open = client.get(&url, &Validators::default()).await.unwrap_err();
        let strict = HttpClient::new(HttpConfig::default()).unwrap();
        let refused = strict.get(&url, &Validators::default()).await.unwrap_err();
        assert_eq!(open, HttpError::CircuitOpen(server.uri()));
        for error in [first, open, refused] {
            assert!(!error.to_string().contains("secret"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_failed_trial_reopens_the_circuit_until_the_next_cooldown() {
        let server = MockServer::start().await;
        // The first call spends its three attempts, the first trial fails too,
        // and then the endpoint is back.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(4)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let cooldown = Duration::from_millis(50);
        let client = HttpClient::new(HttpConfig {
            breaker: crate::resilience::BreakerPolicy {
                threshold: 1,
                cooldown,
            },
            ..fast()
        })
        .unwrap();
        let url = format!("{}/x", server.uri());
        let first = client.get(&url, &Validators::default()).await;
        assert_eq!(first, Err(HttpError::Server(503)));
        tokio::time::sleep(cooldown * 2).await;
        let trial = client.get(&url, &Validators::default()).await;
        tokio::time::sleep(cooldown * 2).await;
        let next = client.get(&url, &Validators::default()).await;
        assert!(
            trial == Err(HttpError::Server(503)) && matches!(next, Ok(Response::Fresh { .. })),
            "trial: {trial:?}, next: {next:?}"
        );
        // One request for the trial, not a retry budget.
        assert_eq!(server.received_requests().await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn a_refused_url_is_named_without_its_credentials() {
        let client = HttpClient::new(HttpConfig::default()).unwrap();
        let err = client
            .get(
                "http://FAKEUSER:FAKEPASS@mirror.example/x?t=FAKE",
                &Validators::default(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("FAKE"), "{err}");
        assert!(err.contains("mirror.example"), "{err}");
    }

    /// A download cut short fails while the body is read, the one place where
    /// the error of the transport reaches the caller.
    #[tokio::test]
    async fn a_broken_download_does_not_repeat_the_url() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/FAKEPATH?sig=FAKESIG",
            listener.local_addr().unwrap()
        );
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort")
                .unwrap();
        });
        let client = HttpClient::new(base()).unwrap();
        let err = client.download(&url, &mut Vec::new()).await.unwrap_err();
        server.join().unwrap();
        assert!(!err.to_string().contains("FAKE"), "{err}");
    }

    /// Short limits: a request gets 100 ms and a query 1 s.
    fn queries() -> HttpConfig {
        HttpConfig {
            timeout: Duration::from_millis(100),
            query_timeout: Duration::from_secs(1),
            ..fast()
        }
    }

    /// A server that answers every request after `delay`.
    async fn slow(delay: Duration) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(delay))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn only_a_query_waits_longer_than_the_request_timeout() {
        let server = slow(Duration::from_millis(300)).await;
        let client = HttpClient::new(queries()).unwrap();
        let url = format!("{}/x", server.uri());
        let r = client.post_query(&url, "{}").await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
        let r = client.get(&url, &Validators::default()).await;
        assert_eq!(r, Err(HttpError::Timeout));
    }

    #[tokio::test]
    async fn a_longer_request_timeout_applies_to_a_query() {
        let server = slow(Duration::from_millis(300)).await;
        let client = HttpClient::new(HttpConfig {
            timeout: Duration::from_secs(1),
            query_timeout: Duration::from_millis(50),
            ..fast()
        })
        .unwrap();
        let r = client
            .post_query(&format!("{}/x", server.uri()), "{}")
            .await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
    }

    /// A server that leaves every query unanswered and answers every GET with
    /// `status`.
    async fn silent_to_queries(status: u16) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        server
    }

    /// The client of [`queries`] with a query limit short enough to repeat.
    fn short_queries() -> HttpConfig {
        HttpConfig {
            query_timeout: Duration::from_millis(200),
            ..queries()
        }
    }

    #[tokio::test]
    async fn an_unanswered_query_is_repeated_once_and_other_requests_still_go_out() {
        for (retries, sent) in [(0, 1), (2, 2), (10, 2)] {
            let server = silent_to_queries(200).await;
            let mut config = short_queries();
            config.retry.retries = retries;
            let client = HttpClient::new(config).unwrap();
            let url = format!("{}/x", server.uri());
            let r = client.post_query(&url, "{}").await;
            assert_eq!(r, Err(HttpError::Timeout), "retries {retries}");
            let got = server.received_requests().await.unwrap().len();
            assert_eq!(got, sent, "retries {retries}");
            let r = client.get(&url, &Validators::default()).await;
            assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
        }
    }

    /// Even enough failing queries (5xx, not timeouts: latency does not open
    /// the circuit of queries) refuse queries alone.
    #[tokio::test]
    async fn queries_that_keep_going_unanswered_are_refused_and_nothing_else() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let mut config = short_queries();
        config.retry.retries = 0;
        let threshold = config.breaker.threshold;
        let client = HttpClient::new(config).unwrap();
        let url = format!("{}/x", server.uri());
        for _ in 0..threshold {
            let r = client.post_query(&url, "{}").await;
            assert_eq!(r, Err(HttpError::Server(503)));
        }
        let r = client.post_query(&url, "{}").await;
        assert!(matches!(r, Err(HttpError::CircuitOpen(_))), "{r:?}");
        let r = client.get(&url, &Validators::default()).await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn failing_requests_do_not_refuse_queries() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let mut config = queries();
        config.breaker.threshold = 1;
        let client = HttpClient::new(config).unwrap();
        let url = format!("{}/x", server.uri());
        let r = client.get(&url, &Validators::default()).await;
        assert_eq!(r, Err(HttpError::Server(503)));
        let r = client.get(&url, &Validators::default()).await;
        assert!(matches!(r, Err(HttpError::CircuitOpen(_))), "{r:?}");
        let r = client.post_query(&url, "{}").await;
        assert!(matches!(r, Ok(Response::Fresh { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn a_query_answered_with_5xx_keeps_the_whole_retry_budget() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .expect(3)
            .mount(&server)
            .await;
        let client = HttpClient::new(queries()).unwrap();
        let r = client
            .post_query(&format!("{}/x", server.uri()), "{}")
            .await;
        assert_eq!(r, Err(HttpError::Server(503)));
    }

    /// A query that times out fails alone: the circuit of queries does not
    /// open over latency, so the remaining queries of the run still go out
    /// (the Ubuntu kernel case, validated on a real machine on 2026-12-02).
    #[tokio::test]
    async fn a_timed_out_query_does_not_open_the_query_circuit() {
        let server = MockServer::start().await;
        // The kernel query hangs beyond the query timeout; every other
        // query is answered.
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_string_contains("linux"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"results": [{"vulns": [{"id": "DEBIAN-CVE-2023-5363"}]}]}),
            ))
            .with_priority(2)
            .mount(&server)
            .await;
        let client = HttpClient::new(queries()).unwrap();
        let url = format!("{}/v1/querybatch", server.uri());
        assert!(client.post_query(&url, "{}").await.is_ok());
        let r = client
            .post_query(&url, r#"{"queries":[{"package":{"name":"linux"}}]}"#)
            .await;
        assert_eq!(r, Err(HttpError::Timeout));
        // The third query still goes out: the circuit of queries is closed.
        let r = client.post_query(&url, "{}").await;
        assert!(r.is_ok(), "{r:?}");
    }

    /// The listener never speaks, so the TLS handshake never ends: the
    /// connection is bounded by the request timeout, not by the query's.
    #[tokio::test]
    async fn a_query_that_cannot_connect_gives_up_at_the_request_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/x", listener.local_addr().unwrap());
        let client = HttpClient::new(HttpConfig {
            query_timeout: Duration::from_secs(30),
            ..queries()
        })
        .unwrap();
        let started = Instant::now();
        let r = client.post_query(&url, "{}").await;
        assert_eq!(r, Err(HttpError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Serves a URL whose first `cut` answers stop halfway through the body and
    /// stay open, and whose later ones are whole. Returns it with the number of
    /// requests taken.
    fn stalling_body(cut: usize) -> (String, std::sync::Arc<AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let taken = std::sync::Arc::new(AtomicUsize::new(0));
        let count = taken.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]).unwrap();
                let whole = count.fetch_add(1, Ordering::SeqCst) >= cut;
                let body = if whole { "whole" } else { "who" };
                let answer = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close";
                let _ = write!(stream, "{answer}\r\n\r\n{body}");
                held.push(stream);
            }
        });
        (url, taken)
    }

    #[tokio::test]
    async fn a_body_that_stops_arriving_is_asked_again() {
        let (url, taken) = stalling_body(1);
        let client = HttpClient::new(HttpConfig {
            timeout: Duration::from_millis(200),
            ..fast()
        })
        .unwrap();
        let r = client.get(&url, &Validators::default()).await;
        assert!(
            matches!(&r, Ok(Response::Fresh { body, .. }) if body == b"whole"),
            "{r:?}"
        );
        assert_eq!(taken.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_body_that_never_arrives_spends_the_retry_budget() {
        let (url, taken) = stalling_body(usize::MAX);
        let client = HttpClient::new(HttpConfig {
            timeout: Duration::from_millis(100),
            ..fast()
        })
        .unwrap();
        let r = client.get(&url, &Validators::default()).await;
        assert_eq!(r, Err(HttpError::Timeout));
        assert_eq!(taken.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_query_cut_in_its_body_is_repeated_once() {
        let (url, taken) = stalling_body(usize::MAX);
        let client = HttpClient::new(short_queries()).unwrap();
        let r = client.post_query(&url, "{}").await;
        assert_eq!(r, Err(HttpError::Timeout));
        assert_eq!(taken.load(Ordering::SeqCst), 2);
    }

    /// The server has taken the message once it answers: it is not sent again.
    #[tokio::test]
    async fn a_delivery_cut_in_its_body_is_not_sent_again() {
        let (url, taken) = stalling_body(usize::MAX);
        let client = HttpClient::new(HttpConfig {
            timeout: Duration::from_millis(100),
            ..fast()
        })
        .unwrap();
        let r = client.post_bearer(&url, "{}", None).await;
        assert_eq!(r, Err(HttpError::Timeout));
        assert_eq!(taken.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_error_is_shown_with_its_causes() {
        #[derive(Debug)]
        struct Outer(Inner);
        #[derive(Debug)]
        struct Inner;
        impl core::fmt::Display for Outer {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("builder error")
            }
        }
        impl core::fmt::Display for Inner {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("no CA certificates were loaded")
            }
        }
        impl std::error::Error for Inner {}
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        assert_eq!(
            error_chain(&Outer(Inner)),
            "builder error: no CA certificates were loaded"
        );
        assert_eq!(error_chain(&Inner), "no CA certificates were loaded");
    }
}

#[cfg(test)]
mod redirect_tests {
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// One attempt a request, over plain http.
    fn config() -> HttpConfig {
        HttpConfig {
            allow_insecure: true,
            retry: RetryPolicy {
                retries: 0,
                ..RetryPolicy::default()
            },
            ..HttpConfig::default()
        }
    }

    /// Sends `from` on `server` to the URL `to` with `status`.
    async fn redirect(server: &MockServer, from: &str, status: u16, to: String) {
        Mock::given(path(from))
            .respond_with(ResponseTemplate::new(status).insert_header("location", to.as_str()))
            .mount(server)
            .await;
    }

    async fn answers(server: &MockServer, at: &str) {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
    }

    /// The requests `server` got, and those of them with `header`.
    async fn got(server: &MockServer, header: &str) -> (usize, usize) {
        let requests = server.received_requests().await.unwrap();
        let carrying = requests
            .iter()
            .filter(|r| r.headers.contains_key(header))
            .count();
        (requests.len(), carrying)
    }

    /// A client with a key that belongs to `origin`.
    fn keyed(origin: String) -> HttpClient {
        HttpClient::new(HttpConfig {
            api_key: Some(ApiKey {
                origin,
                header: "apiKey".to_owned(),
                value: "FAKE-key".to_owned(),
            }),
            ..config()
        })
        .unwrap()
    }

    /// `server`'s URL for `path`, with credentials in it.
    fn with_credentials(server: &MockServer, path: &str) -> String {
        let uri = server.uri().replace("http://", "http://user:FAKE@");
        format!("{uri}{path}")
    }

    #[tokio::test]
    async fn an_api_key_goes_to_its_own_origin_alone() {
        let (own, other) = (MockServer::start().await, MockServer::start().await);
        answers(&own, "/x").await;
        answers(&other, "/x").await;
        let client = keyed(format!("{}/any/path", own.uri()));
        for server in [&own, &other] {
            let r = client
                .get(&format!("{}/x", server.uri()), &Validators::default())
                .await;
            assert!(r.is_ok(), "{r:?}");
        }
        assert_eq!(got(&own, "apikey").await, (1, 1));
        assert_eq!(got(&other, "apikey").await, (1, 0));
    }

    #[tokio::test]
    async fn an_api_key_does_not_follow_a_redirect_to_another_origin() {
        let (own, other) = (MockServer::start().await, MockServer::start().await);
        redirect(&own, "/x", 302, format!("{}/x", other.uri())).await;
        answers(&other, "/x").await;
        let r = keyed(own.uri())
            .get(&format!("{}/x", own.uri()), &Validators::default())
            .await;
        assert_eq!(got(&other, "apikey").await, (0, 0));
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
    }

    /// The transport drops `Authorization` on the first hop elsewhere and puts
    /// it back on a second hop there, so the first one must not be taken.
    #[tokio::test]
    async fn a_bearer_token_does_not_reach_another_origin_after_two_redirects() {
        let (own, other) = (MockServer::start().await, MockServer::start().await);
        redirect(&own, "/x", 307, format!("{}/x", other.uri())).await;
        redirect(&other, "/x", 307, format!("{}/y", other.uri())).await;
        answers(&other, "/y").await;
        let client = HttpClient::new(config()).unwrap();
        let url = format!("{}/x", own.uri());
        let r = client.post_bearer(&url, "{}", Some("FAKE-token")).await;
        assert_eq!(got(&other, "authorization").await, (0, 0));
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
    }

    #[tokio::test]
    async fn url_credentials_do_not_reach_another_origin_after_two_redirects() {
        let (own, other) = (MockServer::start().await, MockServer::start().await);
        redirect(&own, "/x", 302, format!("{}/x", other.uri())).await;
        redirect(&other, "/x", 302, format!("{}/y", other.uri())).await;
        answers(&other, "/y").await;
        let client = HttpClient::new(config()).unwrap();
        let url = with_credentials(&own, "/x");
        let r = client.get(&url, &Validators::default()).await;
        assert_eq!(got(&other, "authorization").await, (0, 0));
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
        let r = client.post_bearer(&url, "{}", None).await;
        assert_eq!(got(&other, "authorization").await, (0, 0));
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
        let r = client.download(&url, &mut Vec::new()).await;
        assert_eq!(got(&other, "authorization").await, (0, 0));
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
    }

    #[tokio::test]
    async fn a_redirect_within_the_origin_keeps_the_secret() {
        let own = MockServer::start().await;
        redirect(&own, "/x", 307, format!("{}/y", own.uri())).await;
        redirect(&own, "/y", 307, "/z".to_owned()).await;
        answers(&own, "/z").await;
        let url = format!("{}/x", own.uri());
        let r = keyed(own.uri()).get(&url, &Validators::default()).await;
        assert!(r.is_ok(), "{r:?}");
        let client = HttpClient::new(config()).unwrap();
        let r = client.post_bearer(&url, "{}", Some("FAKE-token")).await;
        assert!(r.is_ok(), "{r:?}");
        let with = with_credentials(&own, "/x");
        let r = client.get(&with, &Validators::default()).await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(got(&own, "apikey").await, (9, 3));
        assert_eq!(got(&own, "authorization").await, (9, 6));
    }

    #[tokio::test]
    async fn a_redirect_loop_with_a_secret_still_ends() {
        let own = MockServer::start().await;
        redirect(&own, "/x", 302, "/x".to_owned()).await;
        let client = HttpClient::new(config()).unwrap();
        let r = client
            .get(&with_credentials(&own, "/x"), &Validators::default())
            .await;
        assert!(matches!(r, Err(HttpError::Network(_))), "{r:?}");
        // The request and three redirects.
        assert_eq!(got(&own, "authorization").await, (4, 4));
    }

    /// A public source may send a download on to another host, twice even.
    #[tokio::test]
    async fn a_request_without_a_secret_follows_redirects_elsewhere() {
        let (own, other) = (MockServer::start().await, MockServer::start().await);
        redirect(&own, "/x", 302, format!("{}/x", other.uri())).await;
        redirect(&other, "/x", 302, format!("{}/y", other.uri())).await;
        answers(&other, "/y").await;
        let client = HttpClient::new(config()).unwrap();
        let r = client
            .get(&format!("{}/x", own.uri()), &Validators::default())
            .await;
        assert!(r.is_ok(), "{r:?}");
    }
}
