//! Verified-TLS callback client: submit the inspection report and fetch the CAPI
//! bootstrap user-data and the per-host network data (contract §4.2/§4.3/§4.6/§8/§9).
//!
//! Seven requests, all `Authorization: Bearer <token>` over TLS verified against
//! the CA delivered on the cmdline (`beskar7.ca` or `beskar7.ca-der`):
//!   * `POST {api}/api/v1/inspection/{ns}/{host}` — the §6 report. Success is
//!     **202 Accepted** (the controller writes status asynchronously); the client
//!     treats any 2xx as success and retries only *transient* failures.
//!   * `GET {api}/api/v1/bootstrap/{ns}/{host}` — raw CAPI user-data bytes (which
//!     **may contain cluster join secrets**, contract §4.3/§9).
//!   * `GET {api}/api/v1/network-data/{ns}/{host}`: the per-host network data for
//!     the installed OS (v4.3, §4.6): raw bytes on `200`, "none" on `404`, and a
//!     fatal refusal on `409` (the host must not install without its network).
//!   * `POST {api}/api/v1/provisioned/{ns}/{host}` — the provisioning-complete
//!     callback (D-015), fired after the verified whole-disk write + OEM inject
//!     and before the reboot, so the controller learns the deploy outcome. Body is
//!     the fixed advisory `{"status":"provisioned"}`; success is **202 Accepted**,
//!     same retry policy as the inspection POST.
//!   * `POST {api}/api/v1/provision-failed/{ns}/{host}` — the provision-failed
//!     callback (D-015 v4.1), fired on a deploy-step failure (image fetch/digest/
//!     whole-disk write/partition re-read/`COS_OEM` inject) *after* the host has
//!     moved to Deploying, so the controller fails the machine promptly instead of
//!     waiting out its deployment timeout. Body is a small advisory
//!     `{"reason":"<short deploy-step reason>"}` carrying **no secret** (never the
//!     token, nonce, or join data); success is **202 Accepted**, same retry policy
//!     as the inspection POST.
//!   * `POST {api}/api/v1/cleaned/{ns}/{host}`: the cleaning-complete callback
//!     (v4.4 §4.7), fired only after every eligible disk was wiped. Body is the
//!     fixed advisory `{"status":"cleaned"}`.
//!   * `POST {api}/api/v1/clean-failed/{ns}/{host}`: the cleaning-failed callback
//!     (v4.4 §4.8), with `{"reason":"<count and first failed disk>"}`. Both accept
//!     only the cleaning token and use the same retry policy.
//!
//! ## TLS posture (§8)
//! The root store holds *only* the delivered CA — [`RootCertStore::empty`] plus
//! that one cert, never the public webpki roots — and there is deliberately no
//! insecure-skip-verify path: a MITM on these requests is a cluster compromise.
//! The crypto provider is pinned to `ring` (see `Cargo.toml`).
//!
//! ## Secret hygiene (§9)
//! Log lines name a request by its method and route only ([`REQ_INSPECTION`] and
//! friends), never its URL, headers or body. The bearer token lives only in the
//! `Authorization` header it builds at the point of use, and the bootstrap and
//! network data bytes are returned to the caller without ever being formatted. Error values carry only status codes
//! and transport-error *kinds* (never URLs, headers, or bodies), so a logged
//! `ClientError` cannot leak the token or the user-data.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

use crate::cmdline::{BootParams, CallbackCa};
use crate::logger::TARGET_CALLBACK;
use crate::report::InspectionReport;
use crate::secret::Secret;

/// How many times each request is attempted before giving up (1 initial try plus
/// retries on transient failures).
const MAX_ATTEMPTS: u32 = 5;
/// Attempts for the terminal reports (provisioned, cleaned and their failures): about 60s of
/// backoff, so they outlast a controller restart once the disk work cannot be redone.
const REPORT_MAX_ATTEMPTS: u32 = 12;
/// Wall-clock budget for the terminal reports, so attempts that time out stay inside the
/// token's 5-minute grace (§9.1 step 6).
const REPORT_BUDGET: Duration = Duration::from_secs(150);
/// Retries for inspection and the fetches: attempts only, no time budget.
const REQUEST_RETRIES: RetryPolicy = RetryPolicy {
    max_attempts: MAX_ATTEMPTS,
    budget: None,
};
/// Retries for the terminal reports.
const REPORT_RETRIES: RetryPolicy = RetryPolicy {
    max_attempts: REPORT_MAX_ATTEMPTS,
    budget: Some(REPORT_BUDGET),
};
/// First retry backoff; doubles each attempt up to [`BACKOFF_CAP`].
const BACKOFF_BASE: Duration = Duration::from_millis(500);
/// Ceiling on the per-retry backoff so a long run of transient failures does not
/// stretch each wait unboundedly.
const BACKOFF_CAP: Duration = Duration::from_secs(8);
/// TCP connect timeout for each attempt.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall per-request timeout for each attempt (connect + transfer).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Defensive cap on the bootstrap response body. CAPI user-data (cloud-init /
/// Ignition) is far smaller than this; a larger response is treated as an error
/// rather than buffered, so a buggy or hostile server cannot exhaust memory.
const MAX_BOOTSTRAP_BYTES: u64 = 4 * 1024 * 1024;
/// Cap on the network data body: the controller refuses a Secret over 64 KiB
/// (§4.6), so a larger response is a protocol violation, not data.
const MAX_NETWORK_DATA_BYTES: u64 = 64 * 1024;
/// `/network-data` status for "no network data for this host" (§4.6). A v4.2
/// controller without the route answers it too.
const STATUS_NO_NETWORK_DATA: u16 = 404;
/// `/network-data` status for "the host has network data, but its Secret was
/// refused" (§4.6).
const STATUS_NETWORK_DATA_REFUSED: u16 = 409;
/// The fixed, advisory body of the provisioning-complete callback (D-015). The
/// server treats it as advisory — the path/host carry the identity — so it is a
/// small constant and carries nothing secret.
const PROVISIONED_BODY: &[u8] = br#"{"status":"provisioned"}"#;
/// The fixed, advisory body of the cleaning-complete callback (v4.4 §4.7).
const CLEANED_BODY: &[u8] = br#"{"status":"cleaned"}"#;

// Each request as it appears in a log line: method and route, nothing per-host.
const REQ_INSPECTION: &str = "POST /inspection";
const REQ_BOOTSTRAP: &str = "GET /bootstrap";
const REQ_NETWORK_DATA: &str = "GET /network-data";
const REQ_PROVISIONED: &str = "POST /provisioned";
const REQ_PROVISION_FAILED: &str = "POST /provision-failed";
const REQ_CLEANED: &str = "POST /cleaned";
const REQ_CLEAN_FAILED: &str = "POST /clean-failed";

/// Errors from the callback client. Variants deliberately carry no URLs, headers,
/// or bodies — only status codes and transport-error kinds — so logging a
/// `ClientError` cannot leak the bearer token or the bootstrap user-data (§9).
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The callback CA was not valid base64.
    #[error("the callback CA is not valid base64")]
    CaDecode,
    /// `beskar7.ca` decoded but contained no PEM certificate.
    #[error("the callback CA contained no certificate")]
    CaEmpty,
    /// A certificate of the callback CA could not be parsed / added to the trust store.
    #[error("the callback CA is not a valid certificate")]
    CaInvalid,
    /// The callback returned a non-success, non-retryable HTTP status.
    #[error("callback returned HTTP {0}")]
    Http(u16),
    /// A transport-level failure (connect, timeout, TLS handshake, reset). The
    /// kind is a fixed description with no URL or header content.
    #[error("network transport error: {0}")]
    Transport(String),
    /// The response body could not be read.
    #[error("reading response body")]
    Body,
    /// The bootstrap body exceeded [`MAX_BOOTSTRAP_BYTES`].
    #[error("bootstrap user-data exceeds the size limit")]
    BootstrapTooLarge,
    /// The network data body exceeded [`MAX_NETWORK_DATA_BYTES`].
    #[error("network data exceeds the size limit")]
    NetworkDataTooLarge,
    /// The controller refused the host's network data with `409` (§4.6): the ref
    /// is set but its Secret is missing, not opted in, or invalid.
    #[error("network data refused by the controller")]
    NetworkDataRefused,
    /// The report could not be serialized to JSON.
    #[error("serializing the inspection report")]
    Serialize,
    /// All attempts were exhausted; carries the last transient error seen.
    #[error("exhausted retries; last error: {0}")]
    RetriesExhausted(Box<ClientError>),
}

/// A verified-TLS client bound to one host's callback endpoints and bearer token.
pub struct CallbackClient {
    agent: ureq::Agent,
    inspection_url: String,
    bootstrap_url: String,
    network_data_url: String,
    provisioned_url: String,
    provision_failed_url: String,
    cleaned_url: String,
    clean_failed_url: String,
    token: Secret,
}

impl CallbackClient {
    /// Build a client for the host described by `params`, trusting only the CA in
    /// `params.ca`. Fails if the CA cannot be decoded/parsed or TLS setup fails.
    pub fn new(params: &BootParams) -> Result<Self, ClientError> {
        let tls = tls_config(&params.ca)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(CALL_TIMEOUT))
            // No redirects: the callback never redirects, and following a 3xx
            // could be steered cross-scheme/cross-host by a MITM.
            .max_redirects(0)
            // Hand every response back as Ok so classify_status is the single
            // place that decides retryable vs fatal. Without this ureq turns
            // non-2xx into Err(StatusCode) and the same decision would be split
            // across two match arms.
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            agent,
            inspection_url: inspection_url(&params.api, &params.namespace, &params.host),
            bootstrap_url: bootstrap_url(&params.api, &params.namespace, &params.host),
            network_data_url: network_data_url(&params.api, &params.namespace, &params.host),
            provisioned_url: provisioned_url(&params.api, &params.namespace, &params.host),
            provision_failed_url: provision_failed_url(
                &params.api,
                &params.namespace,
                &params.host,
            ),
            cleaned_url: callback_url(&params.api, CLEANED_ROUTE, &params.namespace, &params.host),
            clean_failed_url: callback_url(
                &params.api,
                CLEAN_FAILED_ROUTE,
                &params.namespace,
                &params.host,
            ),
            token: params.token.clone(),
        })
    }

    /// POST the report; treat 202 (any 2xx) as success, retry transient failures
    /// with backoff (§4.2/§9).
    pub fn submit_report(&self, report: &InspectionReport) -> Result<(), ClientError> {
        let body = serde_json::to_vec(report).map_err(|_| ClientError::Serialize)?;
        let auth = self.bearer();
        run_with_retries(REQUEST_RETRIES, wait_and_log(REQ_INSPECTION), |_| {
            let started = Instant::now();
            let result = self
                .agent
                .post(&self.inspection_url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(&body[..]);
            log_attempt(REQ_INSPECTION, &result, started);
            match classify_status(result) {
                Ok(_resp) => Attempt::Done(()),
                Err(verdict) => verdict.into_attempt(),
            }
        })
    }

    /// GET the CAPI bootstrap user-data with the same bearer (§4.3). The returned
    /// bytes may contain cluster join secrets and MUST NOT be logged (§9).
    pub fn fetch_bootstrap(&self) -> Result<Vec<u8>, ClientError> {
        let auth = self.bearer();
        run_with_retries(REQUEST_RETRIES, wait_and_log(REQ_BOOTSTRAP), |_| {
            let started = Instant::now();
            let result = self
                .agent
                .get(&self.bootstrap_url)
                .header("Authorization", &auth)
                .call();
            log_attempt(REQ_BOOTSTRAP, &result, started);
            match classify_status(result) {
                Ok(resp) => {
                    match read_capped(resp, MAX_BOOTSTRAP_BYTES, ClientError::BootstrapTooLarge) {
                        Ok(bytes) => Attempt::Done(bytes),
                        // A mid-stream read failure is transient; an over-limit body
                        // is a fatal protocol violation.
                        Err(ClientError::BootstrapTooLarge) => {
                            Attempt::Fatal(ClientError::BootstrapTooLarge)
                        }
                        Err(e) => Attempt::Retry(e),
                    }
                }
                Err(verdict) => verdict.into_attempt(),
            }
        })
    }

    /// GET the host's network data with the same bearer (§4.6). `Ok(None)` is a
    /// `404`: the host has no network data (or the controller predates v4.3), so
    /// no file is written. A `409` is [`ClientError::NetworkDataRefused`] and is
    /// not retried. Transport failures and `5xx` are retried like the other
    /// callbacks. The bytes are never logged.
    pub fn fetch_network_data(&self) -> Result<Option<Vec<u8>>, ClientError> {
        let auth = self.bearer();
        run_with_retries(REQUEST_RETRIES, wait_and_log(REQ_NETWORK_DATA), |_| {
            let started = Instant::now();
            let result = self
                .agent
                .get(&self.network_data_url)
                .header("Authorization", &auth)
                .call();
            log_attempt(REQ_NETWORK_DATA, &result, started);
            if let Some(attempt) = result
                .as_ref()
                .ok()
                .and_then(|resp| network_data_status_attempt(resp.status().as_u16()))
            {
                return attempt;
            }
            match classify_status(result) {
                Ok(resp) => match read_capped(
                    resp,
                    MAX_NETWORK_DATA_BYTES,
                    ClientError::NetworkDataTooLarge,
                ) {
                    Ok(bytes) => Attempt::Done(Some(bytes)),
                    Err(ClientError::NetworkDataTooLarge) => {
                        Attempt::Fatal(ClientError::NetworkDataTooLarge)
                    }
                    Err(e) => Attempt::Retry(e),
                },
                Err(verdict) => verdict.into_attempt(),
            }
        })
    }

    /// POST the provisioning-complete callback after the verified deploy and
    /// before the reboot (D-015), so the controller learns the host provisioned.
    /// Mirrors [`submit_report`](Self::submit_report): the fixed advisory
    /// [`PROVISIONED_BODY`], the same bearer, 202 (any 2xx) treated as success,
    /// transient transport/5xx failures retried with backoff.
    pub fn provisioned(&self) -> Result<(), ClientError> {
        self.post_json(REQ_PROVISIONED, &self.provisioned_url, PROVISIONED_BODY)
    }

    /// POST the cleaning-complete callback once every disk is wiped (v4.4 §4.7).
    pub fn cleaned(&self) -> Result<(), ClientError> {
        self.post_json(REQ_CLEANED, &self.cleaned_url, CLEANED_BODY)
    }

    /// POST the cleaning-failed callback with a short, secret-free reason (v4.4 §4.8).
    pub fn clean_failed(&self, reason: &str) -> Result<(), ClientError> {
        let body = provision_failed_body(reason)?;
        self.post_json(REQ_CLEAN_FAILED, &self.clean_failed_url, &body)
    }

    /// POST `body` with the bearer; any 2xx is success, transient failures are retried.
    /// `request` names it in log lines.
    fn post_json(&self, request: &'static str, url: &str, body: &[u8]) -> Result<(), ClientError> {
        let auth = self.bearer();
        run_with_retries(REPORT_RETRIES, wait_and_log(request), |_| {
            let started = Instant::now();
            let result = self
                .agent
                .post(url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(body);
            log_attempt(request, &result, started);
            match classify_status(result) {
                Ok(_resp) => Attempt::Done(()),
                Err(verdict) => verdict.into_attempt(),
            }
        })
    }

    /// POST the provision-failed callback when a deploy step fails after the host
    /// has moved to Deploying (D-015 v4.1), so the controller fails the machine
    /// promptly rather than waiting out its deployment timeout. Mirrors
    /// [`provisioned`](Self::provisioned): the same bearer, 202 (any 2xx) treated as
    /// success, transient transport/5xx failures retried with backoff. The body is a
    /// small advisory `{"reason":<reason>}` — `reason` is a short, secret-free
    /// deploy-step description that the caller controls; it is JSON-escaped via
    /// [`provision_failed_body`] and **must never** carry the token, nonce, or join
    /// data (§9).
    pub fn provision_failed(&self, reason: &str) -> Result<(), ClientError> {
        let body = provision_failed_body(reason)?;
        self.post_json(REQ_PROVISION_FAILED, &self.provision_failed_url, &body)
    }

    /// The `Authorization` header value. Built only here, at the point of use —
    /// never logged or stored expanded (§9).
    fn bearer(&self) -> String {
        format!("Bearer {}", self.token.expose())
    }
}

/// Serialize the provision-failed body `{"reason":<reason>}`, JSON-escaping
/// `reason` via serde so a quote, backslash, or control char in the reason cannot
/// break the JSON or smuggle extra fields. `reason` is short and caller-controlled
/// (a deploy-step description) and carries no secret (§9).
fn provision_failed_body(reason: &str) -> Result<Vec<u8>, ClientError> {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        reason: &'a str,
    }
    serde_json::to_vec(&Body { reason }).map_err(|_| ClientError::Serialize)
}

/// A non-success classification of one HTTP attempt: either retry or stop. The
/// success case is carried by the `Ok(ureq::Response)` side of
/// [`classify_status`]'s result, so this enum stays small (no large `Response`
/// variant) and maps cleanly onto [`Attempt`] via [`Verdict::into_attempt`].
enum Verdict {
    /// A transient failure worth retrying.
    Retry(ClientError),
    /// A terminal failure; stop now.
    Fatal(ClientError),
}

impl Verdict {
    /// Lift a verdict into an [`Attempt`] of any success type, so a request
    /// closure can fold the error path uniformly regardless of its `T`.
    fn into_attempt<T>(self) -> Attempt<T> {
        match self {
            Verdict::Retry(e) => Attempt::Retry(e),
            Verdict::Fatal(e) => Attempt::Fatal(e),
        }
    }
}

/// Map a ureq result to `Ok(response)` for any 2xx, or a [`Verdict`]: a retryable
/// status or transport error is [`Verdict::Retry`]; any other status (4xx,
/// unexpected 3xx) is [`Verdict::Fatal`].
fn classify_status(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<ureq::http::Response<ureq::Body>, Verdict> {
    match result {
        Ok(resp) => {
            // http_status_as_error(false) means every status arrives here, so this
            // is the only place that maps a status to retry-or-fail.
            let code = resp.status().as_u16();
            if (200..300).contains(&code) {
                Ok(resp)
            } else if is_transient(code) {
                Err(Verdict::Retry(ClientError::Http(code)))
            } else {
                // redirects are disabled, so a 3xx here is unexpected and fatal.
                Err(Verdict::Fatal(ClientError::Http(code)))
            }
        }
        // Everything left is a transport-level failure: connect, TLS, timeout, IO.
        // All are worth retrying — a TLS failure against a host whose CA we pinned
        // is far more likely a not-yet-ready listener than a changed identity, and
        // the bearer token's short lifetime bounds how long we can keep trying.
        Err(e) => Err(Verdict::Retry(ClientError::Transport(transport_kind(&e)))),
    }
}

/// A short, stable, log-safe label for a transport error. Deliberately not the
/// full Display: these strings reach the controller in a /provision-failed
/// reason, and a URL or header could carry the bearer token (§9).
pub(crate) fn transport_kind(e: &ureq::Error) -> String {
    match e {
        ureq::Error::ConnectionFailed => "connection failed",
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::Tls(_) => "tls",
        ureq::Error::Io(_) => "io",
        ureq::Error::HostNotFound => "host not found",
        ureq::Error::TooManyRedirects => "too many redirects",
        _ => "transport",
    }
    .to_string()
}

/// The `/network-data` statuses with a meaning of their own (§4.6): `404` is "no
/// network data" and `409` is a refusal that must not be retried. `None` leaves
/// the status to [`classify_status`].
fn network_data_status_attempt(status: u16) -> Option<Attempt<Option<Vec<u8>>>> {
    match status {
        STATUS_NO_NETWORK_DATA => Some(Attempt::Done(None)),
        STATUS_NETWORK_DATA_REFUSED => Some(Attempt::Fatal(ClientError::NetworkDataRefused)),
        _ => None,
    }
}

/// Read a response body, failing with `too_large` if it would exceed `limit`
/// bytes. Reads one byte past the limit to distinguish "exactly at the limit"
/// from "over".
fn read_capped(
    resp: ureq::http::Response<ureq::Body>,
    limit: u64,
    too_large: ClientError,
) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    resp.into_body()
        .into_reader()
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ClientError::Body)?;
    if buf.len() as u64 > limit {
        return Err(too_large);
    }
    Ok(buf)
}

/// Whether an HTTP status is a *transient* failure worth retrying. 408 (Request
/// Timeout) and 429 (Too Many Requests) plus all 5xx are transient; every other
/// 4xx (401/403/404/413/400) is terminal — retrying an auth or schema rejection
/// only wastes the token's short lifetime.
pub(crate) fn is_transient(status: u16) -> bool {
    matches!(status, 408 | 429) || (500..=599).contains(&status)
}

/// Backoff for retry `attempt` (0-based): [`BACKOFF_BASE`] doubled per attempt,
/// capped at [`BACKOFF_CAP`].
fn backoff(attempt: u32) -> Duration {
    let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
    BACKOFF_BASE
        .saturating_mul(factor.min(u32::MAX as u64) as u32)
        .min(BACKOFF_CAP)
}

/// The production sleeper used by [`wait_and_log`].
fn sleep(d: Duration) {
    std::thread::sleep(d);
}

/// A failed attempt that [`run_with_retries`] is about to retry.
struct RetryWait<'a> {
    /// The 0-based attempt that failed.
    attempt: u32,
    max_attempts: u32,
    error: &'a ClientError,
    backoff: Duration,
}

/// The production wait for [`run_with_retries`]: log the retry, then sleep.
fn wait_and_log(request: &'static str) -> impl FnMut(&RetryWait<'_>) {
    move |w| {
        log::warn!(target: TARGET_CALLBACK, "{}", retry_line(request, w));
        sleep(w.backoff);
    }
}

/// The console line for a retry, e.g. `GET /bootstrap failed (callback returned
/// HTTP 503), attempt 2/5 in 0.5s`. Built from the request label and the error
/// only, so it cannot carry the token or a body.
fn retry_line(request: &str, w: &RetryWait<'_>) -> String {
    format!(
        "{request} failed ({}), attempt {}/{} in {:.1}s",
        w.error,
        w.attempt + 2,
        w.max_attempts,
        w.backoff.as_secs_f64()
    )
}

/// Debug line for one attempt: the status or the transport error kind, and how long it took.
fn log_attempt(
    request: &str,
    result: &Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    started: Instant,
) {
    let ms = started.elapsed().as_millis();
    match result {
        Ok(resp) => log::debug!(
            target: TARGET_CALLBACK,
            "{request} -> {} ({ms} ms)",
            resp.status().as_u16()
        ),
        Err(e) => log::debug!(
            target: TARGET_CALLBACK,
            "{request} -> {} ({ms} ms)",
            transport_kind(e)
        ),
    }
}

/// The outcome of one attempt inside [`run_with_retries`].
enum Attempt<T> {
    /// Success; return this value.
    Done(T),
    /// Transient failure; retry if the budget allows, else surface this error.
    Retry(ClientError),
    /// Terminal failure; stop immediately with this error.
    Fatal(ClientError),
}

/// How many attempts [`run_with_retries`] makes and how long it may take in all.
#[derive(Debug, Clone, Copy)]
struct RetryPolicy {
    max_attempts: u32,
    /// Retry only while the backoff plus a full [`CALL_TIMEOUT`] attempt still fits.
    budget: Option<Duration>,
}

impl RetryPolicy {
    /// Whether a retry after `backoff`, at `elapsed` into the run, still fits the budget.
    fn fits(&self, elapsed: Duration, backoff: Duration) -> bool {
        self.budget
            .is_none_or(|budget| elapsed + backoff + CALL_TIMEOUT <= budget)
    }
}

/// [`run_with_retries_clocked`] on the wall clock, from now.
fn run_with_retries<T>(
    policy: RetryPolicy,
    wait: impl FnMut(&RetryWait<'_>),
    attempt: impl FnMut(u32) -> Attempt<T>,
) -> Result<T, ClientError> {
    let started = Instant::now();
    run_with_retries_clocked(policy, || started.elapsed(), wait, attempt)
}

/// Run `attempt` up to `policy.max_attempts` times and within `policy.budget` as
/// measured by `elapsed`, calling the injected `wait` (which logs and sleeps
/// [`backoff`] in production) between retries. Pure orchestration over the
/// [`Attempt`] verdicts, with no network knowledge, so the retry logic is
/// unit-tested with scripted outcomes, a fake clock and a no-op wait.
fn run_with_retries_clocked<T>(
    policy: RetryPolicy,
    elapsed: impl Fn() -> Duration,
    mut wait: impl FnMut(&RetryWait<'_>),
    mut attempt: impl FnMut(u32) -> Attempt<T>,
) -> Result<T, ClientError> {
    let max_attempts = policy.max_attempts;
    for n in 0..max_attempts {
        let err = match attempt(n) {
            Attempt::Done(value) => return Ok(value),
            Attempt::Fatal(err) => return Err(err),
            Attempt::Retry(err) => err,
        };
        let pause = backoff(n);
        if n + 1 >= max_attempts || !policy.fits(elapsed(), pause) {
            return Err(ClientError::RetriesExhausted(Box::new(err)));
        }
        wait(&RetryWait {
            attempt: n,
            max_attempts,
            error: &err,
            backoff: pause,
        });
    }
    Err(ClientError::RetriesExhausted(Box::new(ClientError::Body)))
}

/// The certificates of the callback CA, decoded but not validated.
fn ca_certs(ca: &CallbackCa) -> Result<Vec<CertificateDer<'static>>, ClientError> {
    use base64::Engine;
    use rustls::pki_types::pem::PemObject;

    let decode = |value: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| ClientError::CaDecode)
    };
    match ca {
        // PEM parsing lives in rustls-pki-types (re-exported by rustls); rustls-pemfile
        // is unmaintained (RUSTSEC-2025-0134) and is just a thin wrapper around this.
        CallbackCa::Pem(value) => CertificateDer::pem_slice_iter(&decode(value)?)
            .collect::<Result<_, _>>()
            .map_err(|_| ClientError::CaInvalid),
        CallbackCa::Der(value) => value
            .split(',')
            .map(|cert| decode(cert).map(CertificateDer::from))
            .collect(),
    }
}

/// Build a TLS config whose root store trusts *only* the certificates of `ca`. No
/// public roots, no platform trust store, no insecure-skip path (§8).
///
/// ureq 3 builds the rustls ClientConfig itself from `RootCerts::Specific`, which
/// ends in the same `with_root_certificates(store)` call the hand-built config
/// used to make — the pinning property is unchanged.
///
/// One thing ureq does differently matters, and is why the parse below stays:
/// its `RootCerts::Specific` path uses `add_parsable_certificates`, which
/// *silently ignores* anything it cannot parse and only logs the count. Handing
/// it a half-valid bundle would leave a root store quietly missing certs — it
/// still fails closed at handshake time, but as an opaque TLS error rather than
/// a clear CaInvalid at startup. So we parse and validate every cert ourselves
/// first and keep the precise errors.
fn tls_config(ca: &CallbackCa) -> Result<ureq::tls::TlsConfig, ClientError> {
    let certs = ca_certs(ca)?;
    if certs.is_empty() {
        return Err(ClientError::CaEmpty);
    }
    // Prove each cert is one rustls will actually accept as a root, so a bundle
    // ureq would silently drop fails here instead.
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots
            .add(cert.clone())
            .map_err(|_| ClientError::CaInvalid)?;
    }

    let owned: Vec<ureq::tls::Certificate<'static>> = certs
        .iter()
        .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
        .collect();

    Ok(ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crypto_provider())
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(owned)))
        .build())
}

/// The rustls crypto provider for every TLS connection the inspector makes: ring.
///
/// ureq picks aws-lc-rs when a config names no provider (since 3.6), and with the
/// `rustls-no-provider` feature this crate uses it panics instead. So both TLS
/// configs, this module's and the image fetch's, name ring here, which keeps the
/// static-musl build free of a C crypto library. deny.toml bans aws-lc-rs.
///
/// rustls deprecated this constructor in 0.23.48 because ring has no post-quantum
/// key exchange. The provider itself is unchanged and still supported; moving to
/// aws-lc-rs for post-quantum key exchange would be a decision of its own.
#[expect(
    deprecated,
    reason = "ring has no post-quantum key exchange, see above"
)]
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// `{api}/api/v1/inspection/{ns}/{host}`, tolerating a trailing slash on `api`.
fn inspection_url(api: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/inspection/{}/{}",
        api.trim_end_matches('/'),
        namespace,
        host
    )
}

/// `{api}/api/v1/bootstrap/{ns}/{host}`, tolerating a trailing slash on `api`.
fn bootstrap_url(api: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/bootstrap/{}/{}",
        api.trim_end_matches('/'),
        namespace,
        host
    )
}

/// `{api}/api/v1/network-data/{ns}/{host}`, tolerating a trailing slash on `api`.
fn network_data_url(api: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/network-data/{}/{}",
        api.trim_end_matches('/'),
        namespace,
        host
    )
}

/// `{api}/api/v1/provisioned/{ns}/{host}`, tolerating a trailing slash on `api`.
fn provisioned_url(api: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/provisioned/{}/{}",
        api.trim_end_matches('/'),
        namespace,
        host
    )
}

/// Route of the cleaning-complete callback (v4.4 §4.7).
const CLEANED_ROUTE: &str = "cleaned";
/// Route of the cleaning-failed callback (v4.4 §4.8).
const CLEAN_FAILED_ROUTE: &str = "clean-failed";

/// `{api}/api/v1/{route}/{ns}/{host}`, tolerating a trailing slash on `api`.
fn callback_url(api: &str, route: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/{}/{}/{}",
        api.trim_end_matches('/'),
        route,
        namespace,
        host
    )
}

/// `{api}/api/v1/provision-failed/{ns}/{host}`, tolerating a trailing slash on `api`.
fn provision_failed_url(api: &str, namespace: &str, host: &str) -> String {
    format!(
        "{}/api/v1/provision-failed/{}/{}",
        api.trim_end_matches('/'),
        namespace,
        host
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // A throwaway self-signed CA certificate (ed25519, CA:TRUE), generated for
    // these tests only — no private key, no production trust value. It exists to
    // exercise the base64 -> PEM -> RootCertStore path in `tls_config`.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
        MIIBSjCB/aADAgECAhRsJhyh9pg40zXiGsDkFsiW7SmcNzAFBgMrZXAwGjEYMBYG\n\
        A1UEAwwPYmVza2FyNy10ZXN0LWNhMCAXDTI2MDUzMTA2MTYxN1oYDzIxMjYwNTA3\n\
        MDYxNjE3WjAaMRgwFgYDVQQDDA9iZXNrYXI3LXRlc3QtY2EwKjAFBgMrZXADIQDl\n\
        axquhP/TUKRrDoFk08O+n0kA1tqD8nECivLB4nk/q6NTMFEwHQYDVR0OBBYEFHU/\n\
        NoBXWAUxxxuSmFeBgGUTH8qBMB8GA1UdIwQYMBaAFHU/NoBXWAUxxxuSmFeBgGUT\n\
        H8qBMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EADY4LA0q3gVXmd5w8RJci0nOh\n\
        utsoc3Hwix3MnSMV0389zry1JGD5pI8DvaI7Gu2HrfPr31Zgi5csUJdqauqjDg==\n\
        -----END CERTIFICATE-----\n";

    /// The v5.5 fixtures: a CA bundle, and the `/boot` render that carries it as DER.
    const GOLDEN_CALLBACK_CA: &str = include_str!("../test/contract/golden_callback_ca.pem");
    const GOLDEN_CA_DER_BOOT_CMDLINE: &str =
        include_str!("../test/contract/golden_ca_der_boot_cmdline.txt");

    fn pem_ca(pem: &str) -> CallbackCa {
        CallbackCa::Pem(b64(pem.as_bytes()))
    }

    /// The certificates of a PEM bundle, each as base64 DER.
    fn der_parts(pem: &str) -> Vec<String> {
        let certs = ca_certs(&pem_ca(pem)).expect("a PEM bundle");
        certs.iter().map(|c| b64(c.as_ref())).collect()
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn urls_are_built_with_the_contract_paths() {
        assert_eq!(
            inspection_url("https://h:8082", "ns", "node-1"),
            "https://h:8082/api/v1/inspection/ns/node-1"
        );
        assert_eq!(
            bootstrap_url("https://h:8082", "ns", "node-1"),
            "https://h:8082/api/v1/bootstrap/ns/node-1"
        );
        assert_eq!(
            network_data_url("https://h:8082", "ns", "node-1"),
            "https://h:8082/api/v1/network-data/ns/node-1"
        );
        assert_eq!(
            provisioned_url("https://h:8082", "ns", "node-1"),
            "https://h:8082/api/v1/provisioned/ns/node-1"
        );
        assert_eq!(
            provision_failed_url("https://h:8082", "ns", "node-1"),
            "https://h:8082/api/v1/provision-failed/ns/node-1"
        );
    }

    #[test]
    fn url_trailing_slash_on_api_is_tolerated() {
        assert_eq!(
            inspection_url("https://h:8082/", "ns", "h"),
            "https://h:8082/api/v1/inspection/ns/h"
        );
        assert_eq!(
            network_data_url("https://h:8082/", "ns", "h"),
            "https://h:8082/api/v1/network-data/ns/h"
        );
        assert_eq!(
            provisioned_url("https://h:8082/", "ns", "h"),
            "https://h:8082/api/v1/provisioned/ns/h"
        );
        assert_eq!(
            provision_failed_url("https://h:8082/", "ns", "h"),
            "https://h:8082/api/v1/provision-failed/ns/h"
        );
    }

    #[test]
    fn cleaning_urls_are_built_with_the_contract_paths() {
        assert_eq!(
            callback_url("https://h:8082/", CLEANED_ROUTE, "ns", "host-1"),
            "https://h:8082/api/v1/cleaned/ns/host-1"
        );
        assert_eq!(
            callback_url("https://h:8082", CLEAN_FAILED_ROUTE, "ns", "host-1"),
            "https://h:8082/api/v1/clean-failed/ns/host-1"
        );
    }

    #[test]
    fn cleaned_body_is_the_fixed_advisory_json() {
        assert_eq!(CLEANED_BODY, br#"{"status":"cleaned"}"#);
    }

    #[test]
    fn provisioned_body_is_the_fixed_advisory_json() {
        assert_eq!(PROVISIONED_BODY, br#"{"status":"provisioned"}"#);
    }

    #[test]
    fn provision_failed_body_is_the_reason_json() {
        assert_eq!(
            provision_failed_body("image digest mismatch").unwrap(),
            br#"{"reason":"image digest mismatch"}"#
        );
    }

    #[test]
    fn provision_failed_body_json_escapes_the_reason() {
        // A reason with a quote/backslash/control char must be JSON-escaped so it
        // cannot break out of the string or smuggle extra JSON fields.
        let body = provision_failed_body("bad \"quote\" and \\slash\nnewline").unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"reason":"bad \"quote\" and \\slash\nnewline"}"#
        );
        // The escaped body round-trips back to the exact reason.
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["reason"], "bad \"quote\" and \\slash\nnewline");
    }

    #[test]
    fn transient_statuses_retry_terminal_ones_do_not() {
        for s in [408, 429, 500, 502, 503, 504] {
            assert!(is_transient(s), "{s} should be transient");
        }
        for s in [400, 401, 403, 404, 413, 200, 202, 301] {
            assert!(!is_transient(s), "{s} should be terminal");
        }
    }

    #[test]
    fn network_data_404_is_no_data_and_409_is_a_fatal_refusal() {
        assert!(matches!(
            network_data_status_attempt(404),
            Some(Attempt::Done(None))
        ));
        assert!(matches!(
            network_data_status_attempt(409),
            Some(Attempt::Fatal(ClientError::NetworkDataRefused))
        ));
        // Everything else goes through the shared classify_status policy.
        for s in [200, 401, 403, 500, 503] {
            assert!(network_data_status_attempt(s).is_none(), "{s}");
        }
    }

    #[test]
    fn network_data_endpoint_matches_golden_artifact() {
        const GOLDEN: &str = include_str!("../test/contract/golden_network_data_artifact.json");
        let g: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden artifact decodes");
        let ns = g["namespace"].as_str().expect("golden namespace");
        let host = g["host"].as_str().expect("golden host");
        let endpoint = g["endpoint"].as_str().expect("golden endpoint");

        assert_eq!(
            network_data_url("https://h:8082", ns, host),
            format!("https://h:8082{endpoint}")
        );
        assert_eq!(g["maxSizeBytes"].as_u64(), Some(MAX_NETWORK_DATA_BYTES));
        assert_eq!(
            g["statusNoData"].as_u64(),
            Some(u64::from(STATUS_NO_NETWORK_DATA))
        );
        assert_eq!(
            g["statusRefused"].as_u64(),
            Some(u64::from(STATUS_NETWORK_DATA_REFUSED))
        );

        // A 401 has no network data meaning of its own: it is fatal, not retried.
        let unauthorized = g["statusUnauthorized"]
            .as_u64()
            .and_then(|s| u16::try_from(s).ok())
            .expect("golden statusUnauthorized");
        assert!(network_data_status_attempt(unauthorized).is_none());
        assert!(!is_transient(unauthorized));
    }

    #[test]
    fn backoff_is_monotonic_and_capped() {
        assert_eq!(backoff(0), BACKOFF_BASE);
        assert!(backoff(1) > backoff(0));
        assert!(backoff(2) > backoff(1));
        assert_eq!(backoff(3), Duration::from_secs(4));
        // Large attempts saturate at the cap rather than overflowing.
        assert_eq!(backoff(4), BACKOFF_CAP);
        assert_eq!(backoff(60), BACKOFF_CAP);
        assert_eq!(backoff(u32::MAX), BACKOFF_CAP);
    }

    /// A policy with `n` attempts and no time budget.
    fn attempts(n: u32) -> RetryPolicy {
        RetryPolicy {
            max_attempts: n,
            budget: None,
        }
    }

    /// Run the report policy against a fake clock where each attempt takes `per_attempt`,
    /// and return how many attempts ran and the total time spent.
    fn simulate_reports(per_attempt: Duration) -> (u32, Duration) {
        let clock = Cell::new(Duration::ZERO);
        let calls = Cell::new(0u32);
        let _: Result<(), _> = run_with_retries_clocked(
            REPORT_RETRIES,
            || clock.get(),
            |w| clock.set(clock.get() + w.backoff),
            |_n| {
                calls.set(calls.get() + 1);
                clock.set(clock.get() + per_attempt);
                Attempt::Retry(ClientError::Transport("connection failed".into()))
            },
        );
        (calls.get(), clock.get())
    }

    #[test]
    fn report_retries_outlast_a_controller_restart() {
        let (calls, total) = simulate_reports(Duration::from_millis(10));
        assert_eq!(
            calls, REPORT_MAX_ATTEMPTS,
            "refused attempts use every retry"
        );
        assert!(
            total >= Duration::from_secs(60),
            "reports retried for {total:?}"
        );
    }

    #[test]
    fn report_retries_stay_inside_the_budget_when_every_attempt_times_out() {
        let (calls, total) = simulate_reports(CALL_TIMEOUT);
        assert!(
            calls < REPORT_MAX_ATTEMPTS,
            "the budget cut the retries short"
        );
        assert!(total <= REPORT_BUDGET, "reports retried for {total:?}");
    }

    #[test]
    fn retries_succeed_after_transient_failures() {
        let sleeps = Cell::new(0u32);
        let calls = Cell::new(0u32);
        let out = run_with_retries(
            attempts(5),
            |_| sleeps.set(sleeps.get() + 1),
            |_n| {
                let c = calls.get();
                calls.set(c + 1);
                if c < 2 {
                    Attempt::Retry(ClientError::Http(503))
                } else {
                    Attempt::Done(42u32)
                }
            },
        );
        assert_eq!(out.unwrap(), 42);
        assert_eq!(calls.get(), 3); // 2 retries + 1 success
        assert_eq!(sleeps.get(), 2); // one sleep before each retry
    }

    #[test]
    fn fatal_outcome_stops_immediately() {
        let calls = Cell::new(0u32);
        let sleeps = Cell::new(0u32);
        let out: Result<(), _> = run_with_retries(
            attempts(5),
            |_| sleeps.set(sleeps.get() + 1),
            |_n| {
                calls.set(calls.get() + 1);
                Attempt::Fatal(ClientError::Http(401))
            },
        );
        assert!(matches!(out, Err(ClientError::Http(401))));
        assert_eq!(calls.get(), 1); // no further attempts after a fatal
        assert_eq!(sleeps.get(), 0);
    }

    #[test]
    fn exhausting_retries_surfaces_the_last_error() {
        let calls = Cell::new(0u32);
        let sleeps = Cell::new(0u32);
        let out: Result<(), _> = run_with_retries(
            attempts(3),
            |_| sleeps.set(sleeps.get() + 1),
            |_n| {
                calls.set(calls.get() + 1);
                Attempt::Retry(ClientError::Http(503))
            },
        );
        match out {
            Err(ClientError::RetriesExhausted(inner)) => {
                assert!(matches!(*inner, ClientError::Http(503)));
            }
            other => panic!("expected RetriesExhausted, got {other:?}"),
        }
        assert_eq!(calls.get(), 3); // all attempts used
        assert_eq!(sleeps.get(), 2); // no sleep after the final attempt
    }

    #[test]
    fn wait_gets_each_failed_attempt_with_its_backoff() {
        let mut seen = Vec::new();
        let _: Result<(), _> = run_with_retries(
            attempts(3),
            |w| seen.push((w.attempt, w.max_attempts, w.backoff, w.error.to_string())),
            |_n| Attempt::Retry(ClientError::Http(503)),
        );
        assert_eq!(
            seen,
            vec![
                (0, 3, backoff(0), "callback returned HTTP 503".to_string()),
                (1, 3, backoff(1), "callback returned HTTP 503".to_string()),
            ]
        );
    }

    #[test]
    fn retry_line_names_the_request_and_the_next_attempt() {
        let error = ClientError::Transport("connection failed".into());
        let line = retry_line(
            REQ_BOOTSTRAP,
            &RetryWait {
                attempt: 0,
                max_attempts: MAX_ATTEMPTS,
                error: &error,
                backoff: BACKOFF_BASE,
            },
        );
        assert_eq!(
            line,
            "GET /bootstrap failed (network transport error: connection failed), attempt 2/5 in 0.5s"
        );
    }

    /// Pins which fetch path may skip TLS verification. The controller callback
    /// may NOT — it trusts only the CA delivered on the cmdline (§8). The image
    /// fetch may, because the SHA-256 digest is the anchor there (§8.1). Both
    /// mistakes would be silent in normal operation, so assert the split rather
    /// than trusting the two call sites to stay correct.
    #[test]
    fn the_callback_verifies_and_only_the_image_fetch_does_not() {
        let callback = tls_config(&pem_ca(TEST_CA_PEM)).expect("valid CA");
        assert!(
            !callback.disable_verification(),
            "the controller callback must verify"
        );
        assert!(
            matches!(callback.root_certs(), ureq::tls::RootCerts::Specific(_)),
            "the callback must trust only the delivered CA, not platform or webpki roots"
        );

        assert!(
            crate::image::no_verify_tls_config().disable_verification(),
            "the image fetch is the one path that skips verification"
        );
    }

    /// Both TLS configs must name their crypto provider: built with ureq's
    /// `rustls-no-provider`, a config without one panics on its first connection,
    /// which on a host means PID 1 dying at boot.
    #[test]
    fn both_tls_configs_name_the_crypto_provider() {
        let callback = tls_config(&pem_ca(TEST_CA_PEM)).expect("valid CA");
        assert!(
            callback.unversioned_rustls_crypto_provider().is_some(),
            "the controller callback must name its crypto provider"
        );
        assert!(
            crate::image::no_verify_tls_config()
                .unversioned_rustls_crypto_provider()
                .is_some(),
            "the image fetch must name its crypto provider"
        );
    }

    #[test]
    fn tls_config_accepts_a_valid_ca() {
        let cfg = tls_config(&pem_ca(TEST_CA_PEM));
        assert!(cfg.is_ok(), "valid CA should build a config: {cfg:?}");
    }

    #[test]
    fn tls_config_rejects_non_base64() {
        // '!' is outside the base64 alphabet.
        for ca in [
            CallbackCa::Pem("not base64!!!".into()),
            CallbackCa::Der("not base64!!!".into()),
        ] {
            assert!(
                matches!(tls_config(&ca), Err(ClientError::CaDecode)),
                "{ca:?}"
            );
        }
    }

    #[test]
    fn tls_config_rejects_base64_that_is_not_a_certificate() {
        // Valid base64, but the bytes are not a PEM certificate -> no certs found.
        let not_a_cert = pem_ca("hello, this is plainly not a PEM certificate");
        assert!(matches!(tls_config(&not_a_cert), Err(ClientError::CaEmpty)));
    }

    #[test]
    fn the_golden_shorter_ca_holds_the_certificates_of_the_pem() {
        let kernel_line = GOLDEN_CA_DER_BOOT_CMDLINE
            .lines()
            .find(|l| l.starts_with("kernel "))
            .expect("a kernel line");
        let params = BootParams::parse(kernel_line).expect("the golden cmdline parses");
        assert!(matches!(params.ca, CallbackCa::Der(_)), "{:?}", params.ca);

        let certs = ca_certs(&params.ca).expect("the shorter form decodes");
        assert_eq!(certs.len(), 2);
        assert_eq!(certs, ca_certs(&pem_ca(GOLDEN_CALLBACK_CA)).unwrap());
        assert!(CallbackClient::new(&params).is_ok());
    }

    /// Every part must be exactly one certificate: a part that is dropped silently
    /// would leave a trust store without a CA the controller sent.
    #[test]
    fn a_bad_part_of_the_shorter_ca_is_refused() {
        let parts = der_parts(GOLDEN_CALLBACK_CA);
        let (first, second) = (&parts[0], &parts[1]);
        assert!(tls_config(&CallbackCa::Der(first.clone())).is_ok());
        assert!(tls_config(&CallbackCa::Der(format!("{first},{second}"))).is_ok());

        let joined = {
            let certs = ca_certs(&pem_ca(GOLDEN_CALLBACK_CA)).unwrap();
            b64(&[certs[0].as_ref(), certs[1].as_ref()].concat())
        };
        for value in [
            format!("{first},"),
            format!(",{first}"),
            format!("{first},,{second}"),
            format!("{first},{}", b64(b"not a certificate")),
            b64(TEST_CA_PEM.as_bytes()), // the PEM form under the wrong key
            joined,                      // two certificates in one part
        ] {
            assert!(
                matches!(
                    tls_config(&CallbackCa::Der(value.clone())),
                    Err(ClientError::CaInvalid)
                ),
                "{value}"
            );
        }
    }
}
