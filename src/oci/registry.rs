//! Anonymous client for one repository of an OCI registry (§8.3).

use std::io::Read;
use std::time::Duration;

use serde::Deserialize;
use ureq::config::RedirectAuthHeaders;
use ureq::http::header::{ACCEPT, AUTHORIZATION};
use ureq::http::Response;
use ureq::{Body, ResponseExt};

use super::auth::BearerChallenge;
use super::manifest::{Blob, MANIFEST_MEDIA_TYPE};
use super::reference::OciReference;
use crate::client::{is_transient, transport_kind};
use crate::image::{
    no_verify_tls_config, stream_verify, validate_image_scheme, ImageError, Sha256Digest,
    CONNECT_TIMEOUT,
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
/// Downloads of one blob before the run gives up.
const BLOB_ATTEMPTS: u32 = 3;
const BLOB_RETRY_DELAY: Duration = Duration::from_secs(5);
/// The distribution spec's version check endpoint, used to find out if the registry speaks TLS.
const VERSION_CHECK_PATH: &str = "/v2/";
/// `Accept` for a blob: the registry serves it as it was stored.
const ANY_MEDIA_TYPE: &str = "*/*";
const STATUS_UNAUTHORIZED: u16 = 401;
const STATUS_FORBIDDEN: u16 = 403;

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
}

impl Registry {
    /// Pick https, or http when no TLS connection can be made. Any HTTP answer over
    /// https settles it, whatever its status.
    pub fn connect(reference: &OciReference) -> Result<Self, ImageError> {
        let agent = agent();
        let registry = &reference.registry;
        let https = format!("https://{registry}");
        let check = agent
            .get(format!("{https}{VERSION_CHECK_PATH}"))
            .config()
            .max_redirects(0)
            .build()
            .call();
        let base = match check {
            Ok(_) => https,
            Err(e) if is_connection_failure(&e) => {
                log::info!(
                    target: TARGET_IMAGE,
                    "{registry}: no https ({}), using http",
                    transport_kind(&e)
                );
                format!("http://{registry}")
            }
            Err(e) => return Err(transport(&e)),
        };
        Ok(Self {
            agent,
            base,
            repository: reference.repository.clone(),
            token: None,
            retry_delay: BLOB_RETRY_DELAY,
        })
    }

    #[cfg(test)]
    pub(super) fn set_retry_delay(&mut self, delay: Duration) {
        self.retry_delay = delay;
    }

    /// The manifest bytes, verified against `digest`.
    pub fn fetch_manifest(&mut self, digest: &Sha256Digest) -> Result<Vec<u8>, ImageError> {
        let resp = self.get(&format!("manifests/{digest}"), MANIFEST_MEDIA_TYPE)?;
        let bytes = read_capped(resp, MAX_MANIFEST_BYTES)?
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

    /// Hand the body of `blob` to `consume`, and again from the start when the download
    /// breaks, at most [`BLOB_ATTEMPTS`] times.
    pub(super) fn fetch_blob<T>(
        &mut self,
        blob: &Blob,
        mut consume: impl FnMut(&mut dyn Read) -> Result<T, ImageError>,
    ) -> Result<T, ImageError> {
        let path = format!("blobs/{}", blob.digest);
        let mut attempt = 1;
        loop {
            let result = self
                .get(&path, ANY_MEDIA_TYPE)
                .and_then(|resp| consume(&mut resp.into_body().into_reader()));
            let error = match result {
                Err(e) if attempt < BLOB_ATTEMPTS && is_retryable(&e) => e,
                done => return done,
            };
            log::warn!(
                target: TARGET_IMAGE,
                "blob {}: {error}, trying again ({attempt}/{BLOB_ATTEMPTS})",
                blob.digest
            );
            std::thread::sleep(self.retry_delay);
            attempt += 1;
        }
    }

    /// GET a path of the repository, getting a token and asking once more on a `401`.
    fn get(&mut self, path: &str, accept: &str) -> Result<Response<Body>, ImageError> {
        let url = format!("{}/v2/{}/{path}", self.base, self.repository);
        let resp = self.send(&url, accept)?;
        if resp.status().as_u16() != STATUS_UNAUTHORIZED {
            return require_success(resp);
        }
        let challenge =
            BearerChallenge::from_headers(resp.headers()).ok_or(ImageError::RegistryAuth)?;
        self.token = Some(self.fetch_token(&challenge)?);
        let resp = self.send(&url, accept)?;
        if resp.status().as_u16() == STATUS_UNAUTHORIZED {
            return Err(ImageError::RegistryAuth);
        }
        require_success(resp)
    }

    fn send(&self, url: &str, accept: &str) -> Result<Response<Body>, ImageError> {
        let mut request = self.agent.get(url).header(ACCEPT, accept);
        if let Some(token) = &self.token {
            request = request.header(AUTHORIZATION, format!("Bearer {}", token.expose()));
        }
        let resp = request.call().map_err(|e| transport(&e))?;
        log::debug!(
            target: TARGET_IMAGE,
            "GET {url} -> {} from {}",
            resp.status().as_u16(),
            resp.get_uri().host().unwrap_or_default()
        );
        Ok(resp)
    }

    /// An anonymous pull token from the challenge's realm.
    fn fetch_token(&self, challenge: &BearerChallenge) -> Result<Secret, ImageError> {
        validate_image_scheme(&challenge.realm).map_err(|_| ImageError::RegistryAuth)?;
        let pull_scope = format!("repository:{}:pull", self.repository);
        let scope = challenge.scope.as_deref().unwrap_or(&pull_scope);
        let mut request = self.agent.get(&challenge.realm).query("scope", scope);
        if let Some(service) = &challenge.service {
            request = request.query("service", service);
        }
        let resp = request.call().map_err(|e| transport(&e))?;
        if matches!(
            resp.status().as_u16(),
            STATUS_UNAUTHORIZED | STATUS_FORBIDDEN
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

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(no_verify_tls_config())
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_per_read(Some(READ_TIMEOUT))
        .max_redirects(MAX_REDIRECTS)
        // A redirect to another host never carries the registry token (§8.3).
        .redirect_auth_headers(RedirectAuthHeaders::SameHost)
        .http_status_as_error(false)
        .build()
        .into()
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
    ImageError::Transport(transport_kind(e))
}

/// Whether the TCP connection or the TLS handshake failed. An unknown host fails over http too.
fn is_connection_failure(e: &ureq::Error) -> bool {
    matches!(
        e,
        ureq::Error::ConnectionFailed
            | ureq::Error::Io(_)
            | ureq::Error::Timeout(_)
            | ureq::Error::Tls(_)
            | ureq::Error::Rustls(_)
    )
}

/// Failures another download of the same blob can fix.
fn is_retryable(e: &ImageError) -> bool {
    match e {
        ImageError::Transport(_) | ImageError::Read(_) | ImageError::BlobSize { .. } => true,
        ImageError::Http(status) => is_transient(*status),
        _ => false,
    }
}
