//! Anonymous client for one repository of an OCI registry (§8.3).

use std::io::Read;
use std::time::{Duration, Instant};

use serde::Deserialize;
use ureq::config::RedirectAuthHeaders;
use ureq::http::header::{ACCEPT, AUTHORIZATION};
use ureq::http::{Response, StatusCode};
use ureq::typestate::WithoutBody;
use ureq::unversioned::transport::DefaultConnector;
use ureq::{Body, RequestBuilder, ResponseExt};

use super::auth::{BearerChallenge, BEARER};
use super::manifest::{Blob, MANIFEST_MEDIA_TYPE};
use super::reference::OciReference;
use super::resolver::{is_local_address, RegistryResolver};
use super::tls_probe::ProbeFailure;
use crate::client::{is_transient, transport_kind};
use crate::image::{
    no_verify_tls_config, stream_verify, validate_image_scheme, ImageError, Sha256Digest,
    CONNECT_TIMEOUT, RECV_BODY_TIMEOUT,
};
use crate::logger::TARGET_IMAGE;
use crate::secret::Secret;

/// Largest manifest the inspector reads (§8.3).
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Largest token response the inspector reads.
const MAX_TOKEN_BYTES: u64 = 64 * 1024;
/// Redirects followed for one request.
const MAX_REDIRECTS: u32 = 5;
/// Longest wait for the next bytes from the registry.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Tries of one request before the run gives up.
const REQUEST_ATTEMPTS: u32 = 3;
const RETRY_DELAY: Duration = Duration::from_secs(5);
/// Root of the distribution API, which also tells whether the registry speaks TLS.
const API_ROOT: &str = "/v2/";
const MANIFESTS_PATH: &str = "manifests";
const BLOBS_PATH: &str = "blobs";
/// `Accept` for a blob: the registry serves it as it was stored.
const ANY_MEDIA_TYPE: &str = "*/*";
const QUERY_SCOPE: &str = "scope";
const QUERY_SERVICE: &str = "service";
const SCOPE_REPOSITORY: &str = "repository";
const SCOPE_PULL: &str = "pull";

/// Time limits of one deploy.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wait before a failed request is sent again.
    pub retry_delay: Duration,
    /// Time every request of the deploy together may take, the same as an http(s) image gets.
    pub budget: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            retry_delay: RETRY_DELAY,
            budget: RECV_BODY_TIMEOUT,
        }
    }
}

/// The two names registries use for the token.
#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

/// One repository of a registry, with the anonymous token it last handed out.
pub struct Registry {
    agent: ureq::Agent,
    /// `<scheme>://<host>[:<port>]`
    base: String,
    repository: String,
    token: Option<Secret>,
    retry_delay: Duration,
    deadline: Instant,
}

impl Registry {
    /// Pick https, or http when no TLS connection can be made, whatever the HTTP status.
    pub fn connect(reference: &OciReference, limits: Limits) -> Result<Self, ImageError> {
        let registry = &reference.registry;
        let mut client = Self {
            agent: agent(registry),
            base: format!("https://{registry}"),
            repository: reference.repository.clone(),
            token: None,
            retry_delay: limits.retry_delay,
            deadline: Instant::now() + limits.budget,
        };
        if !client.speaks_tls()? {
            client.base = format!("http://{registry}");
        }
        Ok(client)
    }

    /// Whether a TLS connection to the registry can be made; an unclear failure is tried again first.
    fn speaks_tls(&self) -> Result<bool, ImageError> {
        let url = format!("{}{API_ROOT}", self.base);
        let mut attempt = 1;
        loop {
            let check = self
                .agent
                .get(&url)
                .config()
                .max_redirects(0)
                .timeout_global(Some(self.remaining()?))
                .build()
                .call();
            let Err(error) = check else {
                return Ok(true);
            };
            let kind = transport_kind(&error);
            let failure = ProbeFailure::of(&error);
            let gave_up = attempt == REQUEST_ATTEMPTS;
            if gave_up && failure == ProbeFailure::Other {
                return Err(transport(&error));
            }
            if gave_up || failure == ProbeFailure::NoTls {
                log::info!(target: TARGET_IMAGE, "{}: no https ({kind}), using http", self.base);
                return Ok(false);
            }
            log::warn!(
                target: TARGET_IMAGE,
                "{}: {kind}, trying again ({attempt}/{REQUEST_ATTEMPTS})",
                self.base
            );
            std::thread::sleep(self.retry_delay);
            attempt += 1;
        }
    }

    /// What is left of the deploy's time budget.
    fn remaining(&self) -> Result<Duration, ImageError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ImageError::DownloadTimeout);
        }
        Ok(left)
    }

    /// The manifest bytes, verified against `digest`.
    pub fn fetch_manifest(&mut self, digest: &Sha256Digest) -> Result<Vec<u8>, ImageError> {
        let path = format!("{MANIFESTS_PATH}/{digest}");
        let bytes = self
            .with_retries(&path, |registry| {
                let resp = registry.get(&path, MANIFEST_MEDIA_TYPE)?;
                read_capped(resp, MAX_MANIFEST_BYTES)
            })?
            .ok_or(ImageError::UnsupportedImage("the manifest is too large"))?;
        let computed = Sha256Digest::of(&bytes);
        if computed != *digest {
            return Err(ImageError::DigestMismatch {
                expected: digest.to_string(),
                computed: computed.to_string(),
            });
        }
        Ok(bytes)
    }

    /// The verified config bytes. `blob.size` bounds what is held in memory.
    pub fn fetch_config(&mut self, blob: &Blob) -> Result<Vec<u8>, ImageError> {
        self.fetch_blob(blob, |body| {
            let mut bytes = Vec::new();
            verify_blob(body, blob, &mut bytes)?;
            Ok(bytes)
        })
    }

    /// Hand the body of `blob` to `consume`, again from the start when the download breaks.
    pub(super) fn fetch_blob<T>(
        &mut self,
        blob: &Blob,
        mut consume: impl FnMut(&mut dyn Read) -> Result<T, ImageError>,
    ) -> Result<T, ImageError> {
        let path = format!("{BLOBS_PATH}/{}", blob.digest);
        self.with_retries(&path, |registry| {
            let resp = registry.get(&path, ANY_MEDIA_TYPE)?;
            consume(&mut resp.into_body().into_reader())
        })
    }

    /// Run `request` for `path` at most [`REQUEST_ATTEMPTS`] times within the deadline.
    fn with_retries<T>(
        &mut self,
        path: &str,
        mut request: impl FnMut(&mut Self) -> Result<T, ImageError>,
    ) -> Result<T, ImageError> {
        let mut attempt = 1;
        loop {
            let error = match request(self) {
                Err(e) if attempt < REQUEST_ATTEMPTS && is_retryable(&e) => e,
                done => return done,
            };
            self.remaining()?;
            log::warn!(
                target: TARGET_IMAGE,
                "{path}: {error}, trying again ({attempt}/{REQUEST_ATTEMPTS})"
            );
            std::thread::sleep(self.retry_delay);
            attempt += 1;
        }
    }

    /// GET a path of the repository, getting a token and asking once more on a `401`.
    fn get(&mut self, path: &str, accept: &str) -> Result<Response<Body>, ImageError> {
        let url = format!("{}{API_ROOT}{}/{path}", self.base, self.repository);
        let resp = self.send(&url, accept)?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return require_success(resp);
        }
        let challenge =
            BearerChallenge::from_headers(resp.headers()).ok_or(ImageError::RegistryAuth)?;
        self.token = Some(self.fetch_token(&challenge)?);
        let resp = self.send(&url, accept)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Err(ImageError::RegistryAuth);
        }
        require_success(resp)
    }

    fn send(&self, url: &str, accept: &str) -> Result<Response<Body>, ImageError> {
        let mut request = self.agent.get(url).header(ACCEPT, accept);
        if let Some(token) = &self.token {
            request = request.header(AUTHORIZATION, format!("{BEARER} {}", token.expose()));
        }
        let resp = self.call(request)?;
        log::debug!(
            target: TARGET_IMAGE,
            "GET {url} -> {} from {}",
            resp.status().as_u16(),
            resp.get_uri().host().unwrap_or_default()
        );
        Ok(resp)
    }

    /// Send `request` with what is left of the budget, which also covers reading the body.
    fn call(&self, request: RequestBuilder<WithoutBody>) -> Result<Response<Body>, ImageError> {
        request
            .config()
            .timeout_global(Some(self.remaining()?))
            .build()
            .call()
            .map_err(|e| transport(&e))
    }

    /// An anonymous pull token from the challenge's realm.
    fn fetch_token(&self, challenge: &BearerChallenge) -> Result<Secret, ImageError> {
        validate_image_scheme(&challenge.realm).map_err(|_| ImageError::RegistryAuth)?;
        let pull_scope = format!("{SCOPE_REPOSITORY}:{}:{SCOPE_PULL}", self.repository);
        let scope = challenge.scope.as_deref().unwrap_or(&pull_scope);
        let mut request = self.agent.get(&challenge.realm).query(QUERY_SCOPE, scope);
        if let Some(service) = &challenge.service {
            request = request.query(QUERY_SERVICE, service);
        }
        let resp = self.call(request)?;
        if matches!(
            resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(ImageError::RegistryAuth);
        }
        let body = read_capped(require_success(resp)?, MAX_TOKEN_BYTES)?
            .ok_or(ImageError::RegistryAuth)?;
        let parsed: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| ImageError::RegistryAuth)?;
        parsed
            .token
            .or(parsed.access_token)
            .map(Secret::new)
            .ok_or(ImageError::RegistryAuth)
    }
}

/// An agent that follows redirects, but not to a local address off the registry's host.
fn agent(registry: &str) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .tls_config(no_verify_tls_config())
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_per_read(Some(READ_TIMEOUT))
        .max_redirects(MAX_REDIRECTS)
        // A redirect to another host never carries the registry token (§8.3).
        .redirect_auth_headers(RedirectAuthHeaders::SameHost)
        .http_status_as_error(false)
        .build();
    ureq::Agent::with_parts(
        config,
        DefaultConnector::default(),
        RegistryResolver::new(registry),
    )
}

/// Copy `body` to `sink`, checking it has exactly the size and digest of `blob`.
pub(super) fn verify_blob<W: std::io::Write>(
    body: &mut dyn Read,
    blob: &Blob,
    sink: &mut W,
) -> Result<(), ImageError> {
    let limit = blob.size.saturating_add(1);
    let mut limited = body.take(limit);
    let result = stream_verify(&mut limited, &blob.digest, blob.size, sink);
    let got = limit - limited.limit();
    match result {
        Err(ImageError::TooLarge { .. } | ImageError::DigestMismatch { .. })
            if got != blob.size =>
        {
            Err(ImageError::BlobSize {
                expected: blob.size,
                got,
            })
        }
        other => other.map(|_| ()),
    }
}

/// The body of `resp`, or `None` when it is over `limit` bytes.
fn read_capped(resp: Response<Body>, limit: u64) -> Result<Option<Vec<u8>>, ImageError> {
    let mut bytes = Vec::new();
    resp.into_body()
        .into_reader()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(ImageError::Read)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

fn require_success(resp: Response<Body>) -> Result<Response<Body>, ImageError> {
    if !resp.status().is_success() {
        return Err(ImageError::Http(resp.status().as_u16()));
    }
    Ok(resp)
}

fn transport(e: &ureq::Error) -> ImageError {
    if is_local_address(e) {
        return ImageError::LocalAddress;
    }
    if matches!(
        e,
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed | ureq::Error::BadUri(_)
    ) {
        return ImageError::BadRedirect;
    }
    ImageError::Transport(transport_kind(e))
}

/// Failures another try of the same request can fix.
fn is_retryable(e: &ImageError) -> bool {
    match e {
        ImageError::Transport(_) | ImageError::Read(_) | ImageError::BlobSize { .. } => true,
        ImageError::Http(status) => is_transient(*status),
        _ => false,
    }
}
