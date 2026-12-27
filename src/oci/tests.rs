//! End-to-end tests of the OCI image source against a fake registry on loopback.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use super::manifest::{MANIFEST_MEDIA_TYPE, MAX_CONFIG_BYTES};
use super::reference::OciReference;
use super::registry::{Limits, Registry, MAX_MANIFEST_BYTES};
use super::resolver::TEST_STORAGE_HOST;
use super::write::TargetDevice;
use super::OciImage;
use crate::clean::{zero_ranges, Extent};
use crate::image::{ImageError, Sha256Digest};
use crate::probe::testutil::Scratch;

mod block_device;
mod limits;
mod neutral_names;

const REPOSITORY: &str = "images/os";
const TOKEN: &str = "anonymous-token";
const DISK_BYTES: usize = 64 * 1024;
const TOTAL_BYTES: usize = 32 * 1024;
/// What an earlier tenant left on the disk.
const DIRTY: u8 = 0xAA;
/// First byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

/// One request the fake registry got.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    authorization: Option<String>,
}

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    /// Bytes of the body to leave out after announcing its full length.
    cut: usize,
    /// Send the body one byte at a time, this far apart.
    trickle: Option<Duration>,
}

impl Reply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
            cut: 0,
            trickle: None,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::ok("")
        }
    }

    fn header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// A plain http server on loopback; a TLS client gets its connection closed.
struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn start(handler: impl FnMut(&Seen) -> Reply + Send + 'static) -> Self {
        Self::start_on("127.0.0.1", handler)
    }

    fn start_on(host: &str, mut handler: impl FnMut(&Seen) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind((host, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let Some(request) = read_request(&stream) else {
                    continue;
                };
                log.lock().unwrap().push(request.clone());
                // The client may hang up early on purpose.
                let _ = write_reply(&stream, &handler(&request));
            }
        });
        Self { port, seen }
    }

    /// The test image on this server.
    fn reference(&self) -> OciReference {
        let url = format!("oci://127.0.0.1:{}/{REPOSITORY}:v1", self.port);
        OciReference::parse(&url).expect("reference")
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn read_request(stream: &TcpStream) -> Option<Seen> {
    let mut reader = BufReader::new(stream);
    if reader.fill_buf().ok()?.first() == Some(&TLS_HANDSHAKE) {
        return None;
    }
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let path = line.split(' ').nth(1)?.to_string();
    let mut authorization = None;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let Some((name, value)) = header.trim_end().split_once(": ") else {
            break;
        };
        if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.to_string());
        }
    }
    Some(Seen {
        path,
        authorization,
    })
}

fn write_reply(mut stream: &TcpStream, reply: &Reply) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    )?;
    for (name, value) in &reply.headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    let body = &reply.body[..reply.body.len() - reply.cut];
    let Some(pause) = reply.trickle else {
        return stream.write_all(body);
    };
    for byte in body {
        stream.write_all(&[*byte])?;
        std::thread::sleep(pause);
    }
    Ok(())
}

/// An image to publish: its manifest, blobs and the disk it should produce.
struct Fixture {
    manifest: Value,
    blobs: HashMap<String, Vec<u8>>,
    expected: Vec<u8>,
}

impl Fixture {
    /// An image with `chunks` as `(offset, bytes)`.
    fn new(chunks: &[(usize, Vec<u8>)]) -> Self {
        let mut fixture = Self::sized(TOTAL_BYTES, chunks);
        fixture.expected.resize(DISK_BYTES, DIRTY);
        fixture
    }

    /// Like [`Self::new`] for an image of `total` bytes, with no disk after its end.
    fn sized(total: usize, chunks: &[(usize, Vec<u8>)]) -> Self {
        let config = json!({
            "totalSize": total,
            "chunkSize": 4096,
            "format": "raw",
            "osType": "linux",
        })
        .to_string()
        .into_bytes();
        let mut blobs = HashMap::new();
        let mut expected = vec![0; total];
        let mut layers = Vec::new();
        for (offset, bytes) in chunks {
            if let Some(range) = expected.get_mut(*offset..*offset + bytes.len()) {
                range.copy_from_slice(bytes);
            }
            let mut layer = descriptor("application/vnd.kubeswift.vmdisk.chunk.v1", bytes);
            layer["annotations"] = json!({"kubeswift.io/chunk-offset": offset.to_string()});
            layers.push(layer);
            blobs.insert(Sha256Digest::of(bytes).to_string(), bytes.clone());
        }
        let config_type = "application/vnd.kubeswift.vmimage.config.v1+json";
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA_TYPE,
            "artifactType": "application/vnd.kubeswift.vmimage.v1",
            "config": descriptor(config_type, &config),
            "layers": layers,
        });
        blobs.insert(Sha256Digest::of(&config).to_string(), config);
        Self {
            manifest,
            blobs,
            expected,
        }
    }

    /// Two chunks listed out of order, with gaps before, between and after them.
    fn sparse() -> Self {
        Self::new(&[(16384, vec![2; 5000]), (4096, vec![1; 4096])])
    }

    fn manifest_bytes(&self) -> Vec<u8> {
        self.manifest.to_string().into_bytes()
    }

    fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(&self.manifest_bytes())
    }

    fn layer_digest(&self, layer: usize) -> String {
        self.manifest["layers"][layer]["digest"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn config_digest(&self) -> String {
        self.manifest["config"]["digest"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Answers like a registry that holds only this image.
    fn handler(&self) -> impl FnMut(&Seen) -> Reply + Send + 'static {
        let manifest_path = format!("/v2/{REPOSITORY}/manifests/{}", self.digest());
        let manifest = self.manifest_bytes();
        let blob_prefix = format!("/v2/{REPOSITORY}/blobs/");
        let blobs = self.blobs.clone();
        move |request| {
            if request.path == manifest_path {
                return Reply::ok(manifest.clone());
            }
            let blob = request
                .path
                .strip_prefix(&blob_prefix)
                .and_then(|digest| blobs.get(digest));
            match blob {
                Some(bytes) => Reply::ok(bytes.clone()),
                None => Reply::status(404),
            }
        }
    }
}

fn descriptor(media_type: &str, bytes: &[u8]) -> Value {
    json!({
        "mediaType": media_type,
        "digest": Sha256Digest::of(bytes).to_string(),
        "size": bytes.len(),
    })
}

/// A disk image file; `BLKZEROOUT` needs a block device.
struct FileDisk(File);

impl Write for FileDisk {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Seek for FileDisk {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

impl TargetDevice for FileDisk {
    fn zero(&mut self, range: Extent) -> io::Result<()> {
        zero_ranges(&mut self.0, &[range])
    }
}

/// Deploy `digest` from `server` to a dirty disk; returns the result and the disk after it.
fn deploy(
    server: &Server,
    digest: &Sha256Digest,
    disk_bytes: usize,
) -> (Result<u64, ImageError>, Vec<u8>) {
    let limits = Limits {
        retry_delay: Duration::ZERO,
        ..Limits::default()
    };
    deploy_within(server, digest, disk_bytes, limits)
}

/// [`deploy`] with other time limits.
fn deploy_within(
    server: &Server,
    digest: &Sha256Digest,
    disk_bytes: usize,
    limits: Limits,
) -> (Result<u64, ImageError>, Vec<u8>) {
    let scratch = Scratch::new("oci-disk");
    let path = scratch.path().join("disk.img");
    std::fs::write(&path, vec![DIRTY; disk_bytes]).unwrap();
    let file = File::options().write(true).open(&path).unwrap();
    let result = Registry::connect(&server.reference(), limits)
        .and_then(|registry| OciImage::resolve_from(registry, digest, disk_bytes as u64))
        .and_then(|mut image| image.write_to(&mut FileDisk(file)));
    let mut disk = Vec::new();
    File::open(&path).unwrap().read_to_end(&mut disk).unwrap();
    (result, disk)
}

/// Deploy `fixture` and return the error, checking the disk was not touched.
fn refused_before_writing(fixture: &Fixture, disk_bytes: usize) -> ImageError {
    let server = Server::start(fixture.handler());
    let (result, disk) = deploy(&server, &fixture.digest(), disk_bytes);
    assert!(disk.iter().all(|b| *b == DIRTY), "the disk was written");
    result.expect_err("the image must be refused")
}

#[test]
fn chunks_land_at_their_offset_and_every_gap_reads_zero() {
    let fixture = Fixture::sparse();
    let server = Server::start(fixture.handler());
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    assert_eq!(result.expect("deploy"), TOTAL_BYTES as u64);
    assert!(disk == fixture.expected);
    assert!(server.seen().iter().all(|r| !r.path.contains("v1")));
}

#[test]
fn an_all_zero_image_zeroes_the_disk() {
    let mut fixture = Fixture::new(&[]);
    fixture.manifest["layers"] = json!([descriptor("application/vnd.oci.empty.v1+json", b"{}")]);
    let server = Server::start(fixture.handler());
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    result.expect("deploy");
    assert!(disk == fixture.expected);
}

/// `handler` behind a token check, with the token handed out at `/token`.
fn with_token(
    mut handler: impl FnMut(&Seen) -> Reply + Send + 'static,
) -> impl FnMut(&Seen) -> Reply + Send + 'static {
    let mut port = String::new();
    move |request| {
        if request.path.starts_with("/token") {
            return Reply::ok(json!({"token": TOKEN}).to_string());
        }
        if let Some(p) = request.path.strip_prefix("/port/") {
            port = p.to_string();
            return Reply::ok("");
        }
        if request.authorization.as_deref() == Some(&format!("Bearer {TOKEN}")) {
            return handler(request);
        }
        Reply::status(401).header(
            "WWW-Authenticate",
            format!(
                "Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"reg\",\
                 scope=\"repository:{REPOSITORY}:pull\""
            ),
        )
    }
}

/// Tell a [`with_token`] server its own port, which its challenges name.
fn announce_port(server: &Server) {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    write!(stream, "GET /port/{} HTTP/1.1\r\n\r\n", server.port).unwrap();
    stream.read_to_end(&mut Vec::new()).unwrap();
}

#[test]
fn an_anonymous_token_is_fetched_once_and_reused() {
    let fixture = Fixture::sparse();
    let server = Server::start(with_token(fixture.handler()));
    announce_port(&server);
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    result.expect("deploy");
    assert!(disk == fixture.expected);
    let tokens: Vec<String> = server
        .seen()
        .into_iter()
        .filter(|r| r.path.starts_with("/token"))
        .map(|r| r.path)
        .collect();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].contains("service=reg"), "{}", tokens[0]);
    assert!(tokens[0].contains("scope=repository"), "{}", tokens[0]);
}

#[test]
fn a_token_that_expires_mid_run_is_replaced() {
    let fixture = Fixture::sparse();
    let mut inner = fixture.handler();
    let first_chunk = fixture.layer_digest(1);
    let mut expired = false;
    let mut guarded = with_token(move |r| inner(r));
    let server = Server::start(move |request| {
        if request.path.ends_with(&first_chunk) && !expired {
            expired = true;
            let anonymous = Seen {
                authorization: None,
                ..request.clone()
            };
            return guarded(&anonymous);
        }
        guarded(request)
    });
    announce_port(&server);
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    result.expect("deploy");
    assert!(disk == fixture.expected);
}

#[test]
fn a_registry_that_refuses_anonymous_pulls_is_reported() {
    let fixture = Fixture::sparse();
    let digest = fixture.digest();
    let basic = Server::start(|_| {
        Reply::status(401).header("WWW-Authenticate", "Basic realm=\"r\"".to_string())
    });
    assert!(matches!(
        deploy(&basic, &digest, DISK_BYTES).0,
        Err(ImageError::RegistryAuth)
    ));

    let file_realm = Server::start(|_| {
        Reply::status(401).header(
            "WWW-Authenticate",
            "Bearer realm=\"file:///etc/passwd\"".to_string(),
        )
    });
    assert!(matches!(
        deploy(&file_realm, &digest, DISK_BYTES).0,
        Err(ImageError::RegistryAuth)
    ));

    let rejects_token = Server::start(with_token(|_| Reply::status(401)));
    announce_port(&rejects_token);
    assert!(matches!(
        deploy(&rejects_token, &digest, DISK_BYTES).0,
        Err(ImageError::RegistryAuth)
    ));
}

#[test]
fn a_blob_redirect_is_followed_without_the_token() {
    let fixture = Fixture::sparse();
    let storage = Server::start_on(TEST_STORAGE_HOST, fixture.handler());
    let storage_port = storage.port;
    let mut registry = fixture.handler();
    let server = Server::start(with_token(move |request| {
        if !request.path.contains("/blobs/") {
            return registry(request);
        }
        let location = format!("http://{TEST_STORAGE_HOST}:{storage_port}{}", request.path);
        Reply::status(307).header("Location", location)
    }));
    announce_port(&server);
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    result.expect("deploy");
    assert!(disk == fixture.expected);
    let stored = storage.seen();
    assert_eq!(stored.len(), 3, "the config and two chunks");
    assert!(stored.iter().all(|r| r.authorization.is_none()));
}

#[test]
fn redirects_are_bounded_and_stay_on_http() {
    let fixture = Fixture::sparse();
    let looping = Server::start(|r| Reply::status(302).header("Location", format!("{}x", r.path)));
    assert!(matches!(
        deploy(&looping, &fixture.digest(), DISK_BYTES).0,
        Err(ImageError::BadRedirect)
    ));
    assert!(looping.seen().len() < 10);

    let local =
        Server::start(|_| Reply::status(302).header("Location", "file:///etc/passwd".to_string()));
    assert!(matches!(
        deploy(&local, &fixture.digest(), DISK_BYTES).0,
        Err(ImageError::BadRedirect)
    ));
}

#[test]
fn a_bad_manifest_is_refused_before_writing() {
    let fixture = Fixture::sparse();
    let tampered = Server::start(|_| Reply::ok("{}"));
    let (result, disk) = deploy(&tampered, &fixture.digest(), DISK_BYTES);
    assert!(matches!(result, Err(ImageError::DigestMismatch { .. })));
    assert!(disk.iter().all(|b| *b == DIRTY));

    let oversized = vec![b' '; MAX_MANIFEST_BYTES as usize + 1];
    let digest = Sha256Digest::of(&oversized);
    let server = Server::start(move |_| Reply::ok(oversized.clone()));
    assert!(matches!(
        deploy(&server, &digest, DISK_BYTES).0,
        Err(ImageError::UnsupportedImage("the manifest is too large"))
    ));
}

#[test]
fn a_bad_config_is_refused_before_writing() {
    let mut tampered = Fixture::sparse();
    let digest = tampered.config_digest();
    let config = tampered.blobs.get_mut(&digest).unwrap();
    *config = vec![b' '; config.len()];
    assert!(matches!(
        refused_before_writing(&tampered, DISK_BYTES),
        ImageError::DigestMismatch { .. }
    ));

    let mut large = Fixture::sparse();
    large.manifest["config"]["size"] = json!(MAX_CONFIG_BYTES + 1);
    assert!(matches!(
        refused_before_writing(&large, DISK_BYTES),
        ImageError::UnsupportedImage("the config is too large")
    ));
}

#[test]
fn an_image_that_cannot_be_laid_out_is_refused_before_writing() {
    let overlapping = Fixture::new(&[(0, vec![1; 1024]), (512, vec![2; 512])]);
    let misaligned = Fixture::new(&[(100, vec![1; 512])]);
    let past_the_end = Fixture::new(&[(TOTAL_BYTES - 512, vec![1; 1024])]);
    for fixture in [overlapping, misaligned, past_the_end] {
        assert!(matches!(
            refused_before_writing(&fixture, DISK_BYTES),
            ImageError::UnsupportedImage(_)
        ));
    }
    assert!(matches!(
        refused_before_writing(&Fixture::sparse(), TOTAL_BYTES - 512),
        ImageError::TooLarge { .. }
    ));
}

#[test]
fn a_corrupt_chunk_aborts_without_a_retry() {
    let mut fixture = Fixture::sparse();
    let digest = fixture.layer_digest(0);
    fixture.blobs.insert(digest.clone(), vec![9; 5000]);
    let server = Server::start(fixture.handler());
    let (result, _) = deploy(&server, &fixture.digest(), DISK_BYTES);
    assert!(matches!(result, Err(ImageError::DigestMismatch { .. })));
    assert_eq!(downloads(&server, &digest), 1);
}

#[test]
fn a_chunk_of_the_wrong_size_aborts() {
    for size in [4999, 5001] {
        let mut fixture = Fixture::sparse();
        fixture.blobs.insert(fixture.layer_digest(0), vec![2; size]);
        let server = Server::start(fixture.handler());
        let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
        assert!(matches!(
            result,
            Err(ImageError::BlobSize {
                expected: 5000,
                got
            }) if got == size as u64
        ));
        assert!(
            disk[16384 + 5000..TOTAL_BYTES].iter().all(|b| *b == 0),
            "the chunk spilled over its range"
        );
    }
}

#[test]
fn a_missing_chunk_aborts() {
    let mut fixture = Fixture::sparse();
    let digest = fixture.layer_digest(0);
    fixture.blobs.remove(&digest);
    let server = Server::start(fixture.handler());
    let (result, _) = deploy(&server, &fixture.digest(), DISK_BYTES);
    assert!(matches!(result, Err(ImageError::Http(404))));
    assert_eq!(downloads(&server, &digest), 1);
}

#[test]
fn a_broken_download_is_retried_a_bounded_number_of_times() {
    let fixture = Fixture::sparse();
    let digest = fixture.layer_digest(0);

    let flaky = flaky_server(&fixture, 2);
    let (result, disk) = deploy(&flaky, &fixture.digest(), DISK_BYTES);
    result.expect("the third download works");
    assert!(disk == fixture.expected);
    assert_eq!(downloads(&flaky, &digest), 3);

    let broken = flaky_server(&fixture, usize::MAX);
    let (result, _) = deploy(&broken, &fixture.digest(), DISK_BYTES);
    assert!(result.is_err());
    assert_eq!(downloads(&broken, &digest), 3);
}

/// Cuts the first `failures` downloads of the first layer short.
fn flaky_server(fixture: &Fixture, failures: usize) -> Server {
    let digest = fixture.layer_digest(0);
    let mut inner = fixture.handler();
    let mut failed = 0;
    Server::start(move |request| {
        let mut reply = inner(request);
        if request.path.ends_with(&digest) && failed < failures {
            failed += 1;
            reply.cut = 1000;
        }
        reply
    })
}

fn downloads(server: &Server, digest: &str) -> usize {
    server
        .seen()
        .iter()
        .filter(|r| r.path.ends_with(digest))
        .count()
}
