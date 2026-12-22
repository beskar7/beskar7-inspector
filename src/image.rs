//! Digest-pinned fetch of the target whole-disk OS image (contract §8.1).
//!
//! The target image (`beskar7.target`, a Kairos whole-disk raw) is a **distinct
//! trust domain** from the callback endpoints. It MAY be served over plain HTTP;
//! its integrity *and* authenticity come solely from `beskar7.target-digest`
//! (`sha256:<hex>`), delivered on the cmdline over the verified-TLS-derived
//! `/boot` channel. There is no signature — the digest is the only thing binding
//! the bytes to the operator.
//!
//! ## What this module does
//!   * [`Sha256Digest::parse`] — strict `^sha256:[0-9a-f]{64}$` parse of the
//!     cmdline value into 32 raw bytes.
//!   * [`Sha256Digest::of`]: the digest of an in-memory document.
//!   * [`validate_image_scheme`] — accept only `http://` / `https://`, rejecting
//!     `file://`, `unix://`, scheme-less paths, etc. (anti-SSRF, §8.1).
//!   * [`ImageFetcher::fetch_to`] — GET the image (redirects disabled) and
//!     [`stream_verify`] it straight to a caller-provided sink while hashing.
//!   * [`stream_verify`] — the pure, unit-testable core: stream reader→sink,
//!     hash incrementally, enforce the size bound, and compare the finalized
//!     digest with a full-length byte compare. **Returns `Ok` only on a match.**
//!
//! ## TLS posture (§8.1) — deliberately different from the callback client
//! The inspector's trust store holds **only** the cmdline-delivered callback CA
//! (see `src/client.rs`); it has **no** public webpki roots. It therefore cannot
//! and MUST NOT attempt to verify a TLS certificate for an arbitrary operator
//! image host. For an `https://` image, TLS is used for transport encryption
//! only: TLS verification is disabled for this fetch (ureq's disable_verification) but
//! skips trust-anchor and hostname validation. This is contract-sanctioned for
//! the image fetch **only** — the integrity gate is the SHA-256 digest, checked
//! after the whole stream is written — and is NEVER used on the callback path,
//! which pins the delivered CA with full verification.
//!
//! ## Verification model (§8.1): gate the *boot*, not the *write*
//! A whole-disk image is multi-GB, so it is streamed straight to the target sink
//! (the disk, in production) and never buffered in RAM. The digest is computed
//! incrementally over the same bytes. Only a verified-matching digest lets the
//! caller proceed to mount, inject user-data, and reboot; on any mismatch, short
//! read (which simply yields a non-matching digest), or size-limit breach the
//! caller MUST abort. A digest-failed write leaves the disk unbootable by design
//! (the host PXE-falls-back), which is safe because the image carries no secret.
//!
//! ## Secret hygiene (§9)
//! This module handles no secrets — the image is a public artifact, and the
//! digests are public. [`ImageError`] values are therefore safe to log in full,
//! including the expected/computed digests on a mismatch.

use std::fmt;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::logger::{format_bytes, redact_url, TARGET_IMAGE};

/// Maximum image size the inspector will stream before aborting (§8.1 size
/// bound). A build default — v2 defines no `beskar7.*` cmdline override. A Kairos
/// whole-disk raw is a few GB; 16 GiB is a generous ceiling that still stops an
/// unbounded body from exhausting the target disk or stalling provisioning. A
/// real deployment SHOULD additionally cap this by the selected disk's capacity.
pub const DEFAULT_MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Streaming read/write buffer. Large enough for good throughput on a multi-GB
/// image without a meaningful memory footprint.
const READ_BUF_BYTES: usize = 1024 * 1024;

/// TCP connect timeout. Generous: a freshly-PXE-booted host may be on a slow or
/// congested provisioning network.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Total budget for receiving the image body, starting once response headers
/// arrive. ureq 3 has no per-read inactivity timeout — `timeout_recv_body` is a
/// whole-body budget and is explicitly "not restarted for each read" — so the
/// ureq 2 behaviour (bound a stalled server, never cap a legitimately large
/// download) cannot be expressed directly.
///
/// Two hours is chosen to be loose enough that it can only ever catch a stall:
/// DEFAULT_MAX_IMAGE_BYTES is 16 GiB, which this budget covers at roughly
/// 19 Mbit/s — far below anything a provisioning LAN serving the boot images
/// should manage. A real transfer finishing slower than that is already broken.
/// The controller's --deployment-timeout remains the outer backstop.
pub(crate) const RECV_BODY_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
/// At most one progress line per interval: a serial console is slow.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);
const HEADER_CONTENT_LENGTH: &str = "content-length";

/// Errors from fetching/verifying the target image. These carry no secrets — the
/// image and its digest are public — so a logged `ImageError` is safe in full.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    /// `beskar7.target-digest` did not match `^sha256:[0-9a-f]{64}$`.
    #[error("beskar7.target-digest is not a valid sha256:<64-lowercase-hex> digest")]
    InvalidDigestFormat,
    /// `beskar7.target` used a scheme other than `http`/`https`/`oci`.
    #[error("beskar7.target must be an http://, https:// or oci:// URL")]
    UnsupportedScheme,
    /// The image server returned a non-success status (including an unfollowed
    /// 3xx, since redirects are disabled).
    #[error("image server returned HTTP {0}")]
    Http(u16),
    /// A transport-level failure (connect, timeout, TLS handshake, reset). The
    /// kind is a fixed description with no URL or header content.
    #[error("network transport error: {0}")]
    Transport(String),
    /// The image exceeded [`DEFAULT_MAX_IMAGE_BYTES`] (or the caller's bound).
    #[error("image exceeds the maximum size of {max_bytes} bytes")]
    TooLarge {
        /// The bound that was breached.
        max_bytes: u64,
    },
    /// Reading the image stream from the network failed mid-transfer.
    #[error("reading the image stream")]
    Read(#[source] std::io::Error),
    /// Writing the image to the target sink (the disk, in production) failed.
    #[error("writing the image to the target disk")]
    Write(#[source] std::io::Error),
    /// The fully-streamed image did not hash to `beskar7.target-digest`. Both
    /// digests are public and included to aid diagnosis. The caller MUST NOT
    /// mount, inject, or reboot.
    #[error("image digest mismatch: expected {expected}, computed {computed}")]
    DigestMismatch {
        /// The expected digest (from `beskar7.target-digest`).
        expected: String,
        /// The digest computed over the streamed bytes.
        computed: String,
    },
    /// `beskar7.target` is not a valid `oci://` reference (§8.3).
    #[error("beskar7.target is not a valid oci://<registry>/<repository>[:<tag>] reference")]
    InvalidReference,
    /// The OCI manifest or config describes something the inspector must not write (§8.3).
    #[error("unsupported OCI image: {0}")]
    UnsupportedImage(&'static str),
    /// The registry did not grant an anonymous pull.
    #[error("the image registry refused an anonymous pull")]
    RegistryAuth,
    /// The registry sent the inspector to an address of the host itself or its link.
    #[error("the image registry led to a loopback or link-local address")]
    LocalAddress,
    /// The registry redirected in a loop or to something that is not an http(s) URL.
    #[error("the image registry sent a redirect that cannot be followed")]
    BadRedirect,
    /// The download of an OCI image ran out of time.
    #[error("the image download took too long")]
    DownloadTimeout,
    /// An OCI blob did not have the size its descriptor declares.
    #[error("OCI blob size mismatch: expected {expected} bytes, got {got}")]
    BlobSize {
        /// The size in the descriptor.
        expected: u64,
        /// The bytes received, at most one past `expected`.
        got: u64,
    },
}

/// A parsed SHA-256 digest: the 32 raw bytes behind a `sha256:<hex>` string.
/// Comparison is byte-wise (and thus case-independent by construction), and
/// [`Display`](fmt::Display) renders the canonical lowercase `sha256:<hex>` form.
#[derive(Clone, PartialEq, Eq)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Parse `sha256:<64-lowercase-hex>` (contract §8.1 / §5). Rejects a missing
    /// or wrong prefix, a length other than 64 hex chars, any non-`[0-9a-f]`
    /// character (uppercase included — the controller only ever renders the
    /// lowercase form the CRD pattern enforces), and anything else.
    pub fn parse(s: &str) -> Result<Self, ImageError> {
        let hex = s
            .strip_prefix("sha256:")
            .ok_or(ImageError::InvalidDigestFormat)?;
        if hex.len() != 64 {
            return Err(ImageError::InvalidDigestFormat);
        }
        let mut bytes = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_nibble(pair[0]).ok_or(ImageError::InvalidDigestFormat)?;
            let lo = hex_nibble(pair[1]).ok_or(ImageError::InvalidDigestFormat)?;
            bytes[i] = (hi << 4) | lo;
        }
        Ok(Sha256Digest(bytes))
    }

    /// The SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Sha256Digest(Sha256::digest(bytes).into())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Map one lowercase-hex ASCII byte to its nibble value, or `None`. Uppercase is
/// intentionally rejected (the contract digest regex is `[0-9a-f]`).
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Accept only `http://` / `https://` (scheme compared case-insensitively).
/// Everything else — `file://`, `unix://`, a bare path, an empty string — is
/// rejected so a plain-HTTP MITM cannot steer the fetch at a local path or an
/// internal address (§8.1 anti-SSRF).
pub fn validate_image_scheme(url: &str) -> Result<(), ImageError> {
    match url.split_once("://") {
        Some((scheme, _))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            Ok(())
        }
        _ => Err(ImageError::UnsupportedScheme),
    }
}

/// A reusable image-fetch client. Built once; its TLS config disables verification
/// (encryption-only, digest is the integrity anchor) and follows **no** redirects.
pub struct ImageFetcher {
    agent: ureq::Agent,
}

impl Default for ImageFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ImageFetcher {
    /// Build the fetcher. Fails only if the rustls config cannot be constructed.
    pub fn new() -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(no_verify_tls_config())
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_body(Some(RECV_BODY_TIMEOUT))
            // No redirects: §8.1 forbids following a redirect to a non-http(s)
            // target, and safe redirect-following is deferred. An unfollowed 3xx
            // is surfaced as ImageError::Http below.
            .max_redirects(0)
            // Non-2xx arrives as Ok so the status check below is the only place
            // that turns a status into ImageError::Http.
            .http_status_as_error(false)
            .build()
            .into();
        Self { agent }
    }

    /// GET `url` and stream it to `sink`, verifying the fully-written bytes against
    /// `expected` and aborting past `max_bytes`. Returns the number of bytes
    /// written on a verified match. The write to `sink` happens before the digest
    /// gate — on a mismatch the sink holds the (unverified, non-secret) bytes and
    /// the caller MUST NOT proceed to boot them (§8.1).
    pub fn fetch_to<W: Write>(
        &self,
        url: &str,
        expected: &Sha256Digest,
        max_bytes: u64,
        sink: &mut W,
    ) -> Result<u64, ImageError> {
        validate_image_scheme(url)?;
        log::info!(target: TARGET_IMAGE, "fetching {}", redact_url(url));
        let resp = match self.agent.get(url).call() {
            Ok(resp) => {
                let code = resp.status().as_u16();
                // Redirects are disabled, so a 3xx arrives here as Ok; treat any
                // non-2xx as an error rather than streaming a redirect body.
                if !(200..300).contains(&code) {
                    return Err(ImageError::Http(code));
                }
                resp
            }
            Err(e) => return Err(ImageError::Transport(crate::client::transport_kind(&e))),
        };
        let total = resp
            .headers()
            .get(HEADER_CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let started = Instant::now();
        let mut progress = Progress::new(total, started);
        let mut sink = ProgressWriter {
            inner: sink,
            written: 0,
            progress: &mut progress,
        };
        let written = stream_verify(
            resp.into_body().into_reader(),
            expected,
            max_bytes,
            &mut sink,
        )?;
        log::info!(
            target: TARGET_IMAGE,
            "{} written in {}s, digest verified",
            format_bytes(written),
            started.elapsed().as_secs()
        );
        Ok(written)
    }
}

/// Throttles image progress lines to one per [`PROGRESS_INTERVAL`].
pub(crate) struct Progress {
    total: Option<u64>,
    started: Instant,
    last: Instant,
}

impl Progress {
    pub(crate) fn new(total: Option<u64>, now: Instant) -> Self {
        Self {
            total,
            started: now,
            last: now,
        }
    }

    /// The progress line for `written` bytes at `now`, if one is due.
    fn update(&mut self, written: u64, now: Instant) -> Option<String> {
        if now.duration_since(self.last) < PROGRESS_INTERVAL {
            return None;
        }
        self.last = now;
        Some(self.line(written, now))
    }

    /// e.g. `1.2 GiB / 4.0 GiB (30%), 48.0 MiB/s`, or without the total when the
    /// server sent no `Content-Length`.
    fn line(&self, written: u64, now: Instant) -> String {
        let secs = now.duration_since(self.started).as_secs_f64();
        let rate = if secs > 0.0 {
            format_bytes((written as f64 / secs) as u64)
        } else {
            format_bytes(0)
        };
        match self.total {
            Some(total) if total > 0 => format!(
                "{} / {} ({}%), {rate}/s",
                format_bytes(written),
                format_bytes(total),
                written.saturating_mul(100) / total
            ),
            _ => format!("{} written, {rate}/s", format_bytes(written)),
        }
    }
}

/// A sink that logs [`Progress`] as bytes go through it.
pub(crate) struct ProgressWriter<'a, W: Write> {
    pub(crate) inner: &'a mut W,
    /// Bytes counted so far, including any written before this writer.
    pub(crate) written: u64,
    pub(crate) progress: &'a mut Progress,
}

impl<W: Write> Write for ProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        if let Some(line) = self.progress.update(self.written, Instant::now()) {
            log::info!(target: TARGET_IMAGE, "{line}");
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stream `reader` to `sink`, hashing as we go, aborting if more than `max_bytes`
/// arrive, and finally comparing the SHA-256 to `expected` with a full-length
/// byte compare. Pure and transport-agnostic — the network, the disk, and the
/// hash are all injected — so the size bound and the digest gate are unit-tested
/// without a server or a real block device.
///
/// Returns the byte count on a verified match; otherwise an [`ImageError`]. On
/// any error the caller MUST treat the sink's contents as unusable (§8.1).
pub fn stream_verify<R: Read, W: Write>(
    reader: R,
    expected: &Sha256Digest,
    max_bytes: u64,
    sink: &mut W,
) -> Result<u64, ImageError> {
    // Backstop the byte accounting: never pull more than one byte past the bound
    // from the underlying reader, even if the loop's own check had a bug.
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; READ_BUF_BYTES];
    let mut total: u64 = 0;

    loop {
        let n = limited.read(&mut buf).map_err(ImageError::Read)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(ImageError::TooLarge { max_bytes });
        }
        hasher.update(&buf[..n]);
        sink.write_all(&buf[..n]).map_err(ImageError::Write)?;
    }
    sink.flush().map_err(ImageError::Write)?;

    let computed = Sha256Digest(hasher.finalize().into());
    if computed != *expected {
        return Err(ImageError::DigestMismatch {
            expected: expected.to_string(),
            computed: computed.to_string(),
        });
    }
    Ok(total)
}
/// TLS for the image fetch, with verification deliberately disabled.
///
/// The inspector ships no webpki roots and MUST NOT attempt to verify an arbitrary
/// operator image host (§8.1). For this fetch TLS is transport encryption only —
/// the SHA-256 digest in `beskar7.target-digest` is the integrity and authenticity
/// anchor, checked over the fully-written bytes before anything boots them.
///
/// ureq 3 provides this directly, which replaced a hand-rolled `ServerCertVerifier`.
/// That is a real reduction in risk: the old implementation had to re-implement
/// handshake-signature verification itself to avoid accepting a peer that does not
/// hold the key, and getting that wrong would have been silent.
///
/// This is the ONLY place verification is disabled. The controller callback in
/// src/client.rs pins the delivered CA and never takes this path.
pub(crate) fn no_verify_tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::client::crypto_provider())
        .disable_verification(true)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of the empty input — the canonical lowercase digest literal reused
    /// across the format tests.
    const EMPTY_DIGEST: &str =
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn digest_of(data: &[u8]) -> Sha256Digest {
        let mut h = Sha256::new();
        h.update(data);
        Sha256Digest(h.finalize().into())
    }

    #[test]
    fn parse_accepts_valid_lowercase_digest_and_round_trips() {
        let d = Sha256Digest::parse(EMPTY_DIGEST).expect("valid");
        assert_eq!(d.to_string(), EMPTY_DIGEST);
    }

    #[test]
    fn parse_rejects_missing_or_wrong_prefix() {
        // Bare hex with no `sha256:`.
        assert!(matches!(
            Sha256Digest::parse(&EMPTY_DIGEST[7..]),
            Err(ImageError::InvalidDigestFormat)
        ));
        // A different (unsupported) algorithm prefix.
        let sha512ish = format!("sha512:{}", &EMPTY_DIGEST[7..]);
        assert!(matches!(
            Sha256Digest::parse(&sha512ish),
            Err(ImageError::InvalidDigestFormat)
        ));
    }

    #[test]
    fn parse_rejects_wrong_length() {
        let short = format!("sha256:{}", "a".repeat(63));
        let long = format!("sha256:{}", "a".repeat(65));
        assert!(matches!(
            Sha256Digest::parse(&short),
            Err(ImageError::InvalidDigestFormat)
        ));
        assert!(matches!(
            Sha256Digest::parse(&long),
            Err(ImageError::InvalidDigestFormat)
        ));
    }

    #[test]
    fn parse_rejects_non_hex_character() {
        // 'g' is outside [0-9a-f]; 63 valid chars + one invalid keeps length 64.
        let bad = format!("sha256:g{}", "a".repeat(63));
        assert!(matches!(
            Sha256Digest::parse(&bad),
            Err(ImageError::InvalidDigestFormat)
        ));
    }

    #[test]
    fn parse_rejects_uppercase_hex() {
        // The CRD pattern is lowercase-only; uppercase is a malformed digest.
        let upper = format!("sha256:{}", "A".repeat(64));
        assert!(matches!(
            Sha256Digest::parse(&upper),
            Err(ImageError::InvalidDigestFormat)
        ));
    }

    #[test]
    fn scheme_accepts_http_and_https_rejects_others() {
        assert!(validate_image_scheme("http://images.example.com/x.raw").is_ok());
        assert!(validate_image_scheme("https://images.example.com/x.raw").is_ok());
        // Case-insensitive scheme is still accepted.
        assert!(validate_image_scheme("HTTPS://images.example.com/x.raw").is_ok());
        for bad in [
            "file:///etc/passwd",
            "unix:///var/run/x.sock",
            "ftp://images.example.com/x.raw",
            "/dev/sda",
            "images.example.com/x.raw",
            "",
        ] {
            assert!(
                matches!(
                    validate_image_scheme(bad),
                    Err(ImageError::UnsupportedScheme)
                ),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn progress_is_throttled_to_the_interval() {
        let start = Instant::now();
        let mut p = Progress::new(Some(4 * 1024 * 1024 * 1024), start);
        assert_eq!(p.update(1024, start + Duration::from_secs(1)), None);
        let line = p.update(1_288_490_189, start + PROGRESS_INTERVAL);
        assert_eq!(
            line.as_deref(),
            Some("1.2 GiB / 4.0 GiB (30%), 245.8 MiB/s")
        );
        assert_eq!(
            p.update(
                1_300_000_000,
                start + PROGRESS_INTERVAL + Duration::from_secs(1)
            ),
            None
        );
        assert!(p
            .update(1_400_000_000, start + PROGRESS_INTERVAL * 2)
            .is_some());
    }

    #[test]
    fn progress_without_a_total_shows_bytes_and_rate() {
        let start = Instant::now();
        let p = Progress::new(None, start);
        assert_eq!(
            p.line(10 * 1024 * 1024, start + Duration::from_secs(10)),
            "10.0 MiB written, 1.0 MiB/s"
        );
    }

    #[test]
    fn progress_writer_passes_every_byte_through() {
        let mut inner = Vec::new();
        let mut progress = Progress::new(None, Instant::now());
        let mut w = ProgressWriter {
            inner: &mut inner,
            written: 0,
            progress: &mut progress,
        };
        w.write_all(b"abc").unwrap();
        w.write_all(b"def").unwrap();
        assert_eq!(w.written, 6);
        assert_eq!(inner, b"abcdef");
    }

    #[test]
    fn stream_verify_matches_and_returns_length() {
        let data = b"whole-disk image bytes for the happy path";
        let expected = digest_of(data);
        let mut sink = Vec::new();
        let n = stream_verify(&data[..], &expected, 1024, &mut sink).expect("match");
        assert_eq!(n, data.len() as u64);
        assert_eq!(sink, data);
    }

    #[test]
    fn stream_verify_reports_mismatch_but_still_wrote_the_bytes() {
        // The write precedes the gate (§8.1): the sink fills, but the boot
        // decision is refused.
        let actual = b"the bytes actually served";
        let expected = digest_of(b"a different, expected image");
        let mut sink = Vec::new();
        let err = stream_verify(&actual[..], &expected, 1024, &mut sink).unwrap_err();
        match err {
            ImageError::DigestMismatch {
                expected: e,
                computed: c,
            } => {
                assert_eq!(e, digest_of(b"a different, expected image").to_string());
                assert_eq!(c, digest_of(actual).to_string());
            }
            other => panic!("expected DigestMismatch, got {other:?}"),
        }
        assert_eq!(sink, actual, "bytes are written before the gate");
    }

    #[test]
    fn stream_verify_aborts_over_the_size_bound() {
        let data = vec![0xABu8; 100];
        let expected = digest_of(&data);
        let mut sink = Vec::new();
        let err = stream_verify(&data[..], &expected, 50, &mut sink).unwrap_err();
        assert!(matches!(err, ImageError::TooLarge { max_bytes: 50 }));
    }

    #[test]
    fn stream_verify_accepts_a_body_exactly_at_the_bound() {
        let data = vec![0x5Au8; 64];
        let expected = digest_of(&data);
        let mut sink = Vec::new();
        let n = stream_verify(&data[..], &expected, 64, &mut sink).expect("at-limit is ok");
        assert_eq!(n, 64);
        assert_eq!(sink.len(), 64);
    }

    #[test]
    fn stream_verify_handles_empty_body_with_empty_digest() {
        let expected = Sha256Digest::parse(EMPTY_DIGEST).expect("valid");
        let mut sink = Vec::new();
        let n = stream_verify(&b""[..], &expected, 1024, &mut sink).expect("empty matches");
        assert_eq!(n, 0);
        assert!(sink.is_empty());
    }

    #[test]
    fn fetcher_builds() {
        let _ = ImageFetcher::new();
    }

    #[test]
    fn no_verify_config_disables_verification() {
        assert!(
            no_verify_tls_config().disable_verification(),
            "the image fetch ships no roots and relies on the digest instead (§8.1)"
        );
    }
}
