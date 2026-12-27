//! Time limits, retries and where a registry may send the inspector.

use std::time::Instant;

use super::*;

/// Far below what the trickled chunk needs, far above what the rest of the deploy needs.
const SHORT_BUDGET: Duration = Duration::from_millis(1500);
const TRICKLE_PAUSE: Duration = Duration::from_millis(20);

#[test]
fn a_trickling_registry_runs_out_of_time() {
    let fixture = Fixture::sparse();
    let digest = fixture.layer_digest(0);
    let mut inner = fixture.handler();
    let slow = digest.clone();
    let server = Server::start(move |request| {
        let mut reply = inner(request);
        if request.path.ends_with(&slow) {
            reply.trickle = Some(TRICKLE_PAUSE);
        }
        reply
    });
    let limits = Limits {
        retry_delay: Duration::ZERO,
        budget: SHORT_BUDGET,
    };
    let started = Instant::now();
    let (result, _) = deploy_within(&server, &fixture.digest(), DISK_BYTES, limits);
    assert!(
        matches!(result, Err(ImageError::DownloadTimeout)),
        "{result:?}"
    );
    assert!(started.elapsed() < SHORT_BUDGET * 4);
    assert_eq!(downloads(&server, &digest), 1);
}

/// `inner`, with the first two requests whose path has `part` answered `503`.
fn unavailable_twice(
    part: &'static str,
    mut inner: impl FnMut(&Seen) -> Reply + Send + 'static,
) -> impl FnMut(&Seen) -> Reply + Send + 'static {
    let mut failed = 0;
    move |request| {
        if request.path.contains(part) && failed < 2 {
            failed += 1;
            return Reply::status(503);
        }
        inner(request)
    }
}

#[test]
fn a_manifest_or_token_that_fails_for_a_moment_is_asked_for_again() {
    let fixture = Fixture::sparse();
    let manifest = Server::start(unavailable_twice("/manifests/", fixture.handler()));
    let token = Server::start(unavailable_twice("/token", with_token(fixture.handler())));
    announce_port(&token);
    for server in [manifest, token] {
        let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
        result.expect("the third try works");
        assert!(disk == fixture.expected);
    }
}

#[test]
fn a_missing_manifest_is_not_asked_for_again() {
    let server = Server::start(|_| Reply::status(404));
    let (result, _) = deploy(&server, &Fixture::sparse().digest(), DISK_BYTES);
    assert!(matches!(result, Err(ImageError::Http(404))));
    assert_eq!(server.seen().len(), 1);
}

#[test]
fn a_redirect_to_the_same_http_host_keeps_the_token() {
    const MOVED: &str = "/moved";
    let fixture = Fixture::sparse();
    let mut inner = fixture.handler();
    let server = Server::start(with_token(move |request| {
        if let Some(path) = request.path.strip_prefix(MOVED) {
            return inner(&Seen {
                path: path.to_string(),
                ..request.clone()
            });
        }
        Reply::status(307).header("Location", format!("{MOVED}{}", request.path))
    }));
    announce_port(&server);
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    result.expect("deploy");
    assert!(disk == fixture.expected);
}

#[test]
fn a_redirect_to_a_local_address_is_refused() {
    let fixture = Fixture::sparse();
    let internal = Server::start(fixture.handler());
    let port = internal.port;
    let server = Server::start(move |request| {
        // `localhost` is another host than the `127.0.0.1` of the registry.
        let location = format!("http://localhost:{port}{}", request.path);
        Reply::status(307).header("Location", location)
    });
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    assert!(
        matches!(result, Err(ImageError::LocalAddress)),
        "{result:?}"
    );
    assert!(internal.seen().is_empty());
    assert_eq!(server.seen().len(), 1, "a refusal is not retried");
    assert!(disk.iter().all(|b| *b == DIRTY));
}

#[test]
fn a_token_realm_at_a_local_address_is_refused() {
    let internal = Server::start(|_| Reply::ok(json!({"token": TOKEN}).to_string()));
    let challenge = format!("Bearer realm=\"http://localhost:{}/token\"", internal.port);
    let server =
        Server::start(move |_| Reply::status(401).header("WWW-Authenticate", challenge.clone()));
    let (result, _) = deploy(&server, &Fixture::sparse().digest(), DISK_BYTES);
    assert!(
        matches!(result, Err(ImageError::LocalAddress)),
        "{result:?}"
    );
    assert!(internal.seen().is_empty());
}

#[test]
fn a_registry_that_answers_tls_in_plain_http_is_used_without_a_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        }
    });
    let url = format!("oci://127.0.0.1:{port}/{REPOSITORY}");
    let limits = Limits::default();
    let started = Instant::now();
    Registry::connect(&OciReference::parse(&url).unwrap(), limits).expect("http fallback");
    assert!(started.elapsed() < limits.retry_delay);
}
