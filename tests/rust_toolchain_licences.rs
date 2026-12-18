//! The vendored toolchain licence texts (`licenses/rust-toolchain/`) belong to
//! the Rust version the `Dockerfile` builds with.
//!
//! The image build refuses a builder whose rustc is not `RUST_VERSION`; this test
//! catches a change of the `rust:` base image in CI, where the image is not built,
//! so the texts are refreshed in the same pull request.

use std::fs;
use std::path::PathBuf;

/// Prefix of the build stage's base image in the `Dockerfile`.
const RUST_IMAGE_PREFIX: &str = "FROM rust:";

/// Texts that must be present next to `RUST_VERSION`.
const VENDORED_TEXTS: [&str; 3] = [
    "musl-COPYRIGHT",
    "libunwind-LICENSE.TXT",
    "compiler-rt-LICENSE.TXT",
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The `major.minor` of the `rust:` image tag, for example `1.100` from `rust:1.100-alpine3.24@sha256:…`.
fn dockerfile_rust_version() -> String {
    let dockerfile = fs::read_to_string(repo().join("Dockerfile")).expect("Dockerfile");
    let line = dockerfile
        .lines()
        .find(|l| l.starts_with(RUST_IMAGE_PREFIX))
        .expect("the Dockerfile has a `FROM rust:` stage");
    let tag = &line[RUST_IMAGE_PREFIX.len()..];
    tag.split(['-', '@', ' '])
        .next()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn vendored_texts_match_the_builder_rust_version() {
    let recorded = fs::read_to_string(repo().join("licenses/rust-toolchain/RUST_VERSION"))
        .expect("licenses/rust-toolchain/RUST_VERSION");
    assert_eq!(
        recorded.trim(),
        dockerfile_rust_version(),
        "the Dockerfile builds with another Rust version than licenses/rust-toolchain/ describes; \
         refresh the texts as licenses/rust-toolchain/README.md says"
    );
}

#[test]
fn vendored_texts_are_present() {
    for name in VENDORED_TEXTS {
        let path = repo().join("licenses/rust-toolchain").join(name);
        let len = fs::metadata(&path)
            .unwrap_or_else(|_| panic!("licenses/rust-toolchain/{name} is missing"))
            .len();
        assert!(len > 0, "licenses/rust-toolchain/{name} is empty");
    }
}
